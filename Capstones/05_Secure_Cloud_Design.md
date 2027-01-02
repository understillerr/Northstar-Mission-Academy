# Portfolio package 5: Secure cloud infrastructure

Prerequisites: [Mission 23: Review a cloud design before it is deployed](../Lessons/23_Cloud_security/99_Mission.md), [Mission 13: Make a secure design measurable and recoverable](../Lessons/13_Security_architecture_and_resilience/99_Mission.md) and the Try it in [Lesson 23.7: Cloud incident response and cleanup](../Lessons/23_Cloud_security/23-07_cloud-ir.md). Each Mission lists the lessons it builds on under "Before you start".

A portfolio package collects work you have already finished and shows it to a reader as one project. It asks for nothing new; the capstones do. The [portfolio playbook](00_Portfolio_Playbook.md) helps you choose. Keep data synthetic and follow the [safe lab setup guide](../Reference_Library/Orientation/01_Safe_Lab_Setup.md).

## Build brief

This package is not new work. It is Mission 23's cloud design review, Mission 13's recovery plan and the cost and teardown parts of Lesson 23.7's Try it, packaged as one cloud infrastructure project: find every place a planned cloud design breaks its baseline without flagging what is allowed, prove the services can come back within their targets for a set budget, and show how spend is watched and how a teardown is verified. If both Missions and the Try it are finished, the build is finished and only the evidence list below is left. If one is unfinished, finish it there, not here.

Build estimate: Mission 13 says to plan two to three hours. Mission 23 takes about three to four hours. Lesson 23.7's Try it says about 25 minutes. Packaging is extra and comes out of the time for writing up that the playbook plans.

Part A, the design review ([Mission 23](../Lessons/23_Cloud_security/99_Mission.md), tasks 1 to 8):

1. Task 1: make the design package from a seed, read `baseline.json` and `decisions.json` first, note the review date and mark each decision active or expired.
2. Tasks 2 to 5: write `submission/probe.py`, which prints one JSON object with `findings` and `report`. Each finding has `file`, `path`, `class`, `severity`, `reason` and `fix`, and its path points at the exact item the baseline rule names. Skip an item only if an active decision names its file and path, report an item whose decision has expired, and never copy a secret value into the output.
3. Task 6: write the report with exactly four sections in order: `Scope`, `Findings`, `Approved deviations` and `Limits`.
4. Task 7: run `python3 mission23.py check state submission` until it passes, then make a fresh package from another seed and check it without changing your code.
5. Task 8: answer the four questions of "After you close it" in `submission/after.json`, for both seeds, until the last line of the check accepts them.

Part B, recovery ([Mission 13](../Lessons/13_Security_architecture_and_resilience/99_Mission.md), tasks 1 to 8):

1. Tasks 1 to 3: read the service catalog, mark which copies survive the incident, work out the restore order with `tsort`, and calculate each service's achieved RPO and which services have no protected copy.
2. Tasks 4 and 5: calculate achieved RTO yourself through the restore order, then name every unmet requirement of each critical service that is not ready, and for each RTO problem the service whose restore time you would cut.
3. Tasks 6 and 7: choose fixes from the priced list so every critical service is ready at or under your budget, and run `python3 mission13.py check state answer.json` until it prints `PASS`.
4. Task 8: write `recovery-plan.md` for Dana.

Part C, spend and teardown ([Lesson 23.7](../Lessons/23_Cloud_security/23-07_cloud-ir.md), Try it Parts 3 and 5):

1. Part 3: run the cost check on the added December 12 day and explain what the fixed threshold misses.
2. Part 5: run the teardown check on `inventory-final.json` and write the two- or three-sentence teardown sign-off for Pat Walsh (`pwalsh`).

Label each part for what it is. Mission 23 is a static review of JSON descriptions: nothing is deployed, no cloud account is used and no network call is made. Mission 13's catalog and the Try it's billing and inventory files are made-up data. Nothing in this package is a live deployment.

No VM is needed. Mission 23, Mission 13 and the Try it all run in WSL2 Ubuntu with Python 3, and Mission 13 also uses `jq` and `tsort`. Native Windows Python cannot run Mission 23's checker; if neither WSL2 nor a VM is available, follow Mission 23's "If your computer can't run a VM" section and label that part as reviewed by hand, not checked. Record which system and Python version you used, because Mission 13's catalog for a given seed can differ between Python versions.

## Required evidence

From Part A: the items Mission 23 lists under "What to hand in": `submission/probe.py`, the `checked-findings.json` and `checked-report.md` the checker writes after a pass, and the short note for Pat. Add `after.json` for both seeds, the four answers of "After you close it", the seeds you used and the check output for both the first and the fresh seed. If you finished Mission 23 before that section existed, `after.json` is new: make the same seed again in a new folder for it.

From Part B: the items Mission 13 lists under "What to hand in": `answer.json` and the `PASS` output; your own RTO working; your notes from tasks 1, 3, 5 and 6; `recovery-plan.md`; and the paragraph on the trap.

From Part C: your answer to Part 3 and the Part 5 teardown sign-off with the check output it rests on.

Both Missions already have you build a `module-23` and a `module-13` portfolio folder. Do not make a second copy. Put the Part C answer and sign-off in `module-23` as `teardown-signoff.md`, and in `module-23`'s README add one line under "What it is" that names `module-13` as the recovery half of this package.

## Portfolio rubric (100 points)

- Scope and architecture: 20. Clear assets, trust boundaries, and authorization.
- Working implementation or accurately labeled simulation: 25. Reproducible steps and observed results.
- Meaningful tests: 25. Positive, negative, boundary, and failure cases.
- Security reasoning: 20. Evidence, tradeoffs, limitations, and recovery.
- Communication: 10. Readable README and a three-minute demonstration.

Neither Mission has a 100-point rubric, so this is the course's general one. For Meaningful tests, the Missions already give you most of it: the passing checks on both Missions are the positive cases; the items that look risky but are not findings (the public HTTPS rule, the `BoolIfExists` MFA deny, the read-only `Describe` wildcard, the snapshot shared with one named account, the `_ref` key and the items an active decision covers) are the negative cases, and the shortcuts under Mission 23's "Check your work" show what reporting them costs; a decision that expires on the review date itself, an expired decision, a frequent copy on the same host and a backup that was never restore-tested are the boundary and failure cases; and Mission 23's fresh seed is the test your reviewer was not written against. A passing checker is not the score: Mission 23's checker grades locations and classes, not your severities, reasons and fixes, so score each line from your notes.

Aim for 80+, with no unsafe scope and no claim of a deployment, cloud account or live check you did not make. Ask a classmate to make a Mission 23 package from a seed you name and get a pass from your `probe.py` using only your README. Before publishing, remove credentials, personal information, generated packages and raw device identifiers. Publication is your separate decision; this course does not upload anything.

## Scoring guide

Use this with the rubric above. Score each line at the level its evidence reaches in your write-up; when a line sits between two levels, take the lower. Evidence means a file, an output or a sentence in the project folder, not something you remember doing. A line with no evidence scores 0.

| Line (points) | Full: 90% of the line or more | Partial: 50 to 89% | Low: under 50% |
|---|---|---|---|
| Scope and architecture (20) | Names the three parts (Mission 23 design review, Mission 13 recovery, Lesson 23.7 spend and teardown) and labels each: a static review of JSON descriptions, made-up catalog and billing data, nothing deployed, no cloud account, no network call. | The parts are described but one label is missing, so a reader could take part of it for a live deployment. | A claim of a deployment, cloud account or live check that was not made. |
| Working implementation or accurately labeled simulation (25) | `submission/probe.py` with the `checked-findings.json` and `checked-report.md` the checker wrote, the seeds and the check output for both the first and a fresh seed; `answer.json` and Mission 13's `PASS`; the Part C answer and the teardown sign-off with the check output it rests on; system and Python version recorded. | Passing outputs for one seed only, or the Python version missing (Mission 13's catalog can differ between versions). | Outputs with no seeds, or a part reviewed by hand and not labeled that way. |
| Meaningful tests (25) | Positive: both Missions' passing checks. Negative: the risky-looking items that are not findings (the public HTTPS rule, the `BoolIfExists` MFA deny, the read-only `Describe` wildcard, the snapshot shared with one named account, the `_ref` key, items an active decision covers). Boundary and failure: a decision expiring on the review date, an expired decision, a frequent copy on the same host, a never-tested backup. The fresh seed is the test the reviewer was not written against. | Passing checks and the fresh seed, but the negative items are not shown as deliberately left out. | One seed's pass and nothing else. |
| Security reasoning (20) | Severities, reasons and fixes argued for each finding (the checker grades only locations and classes); your own RTO working; the budget choice explained; what the fixed cost threshold misses; what the teardown check can and cannot prove. | Findings with severities but thin reasons, or the RTO taken from the checker instead of worked. | Findings listed with no reasons. |
| Communication (10) | Mission 23's report has exactly its four sections; `recovery-plan.md` reads for Dana; `teardown-signoff.md` is in `module-23` and its README names `module-13` as the recovery half; a three-minute demonstration; generated packages left out. | Usable documents, but no demonstration or a missing link line. | A reader can't tell what was reviewed or how to check it. |

## Worked examples (FAKE data)

Both submissions below are made up for this page. Their seeds, names, counts and scores are invented to show how the rubric reads evidence; none of it is output from a real run, and none of it should be copied into your own README.

**Strong submission (FAKE), 91 of 100: meets the 80+ aim.** Gia Moreno (FAKE) finished both Missions and the Try it parts.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 19 | All three parts named and labeled; "nothing here is a live deployment" in the first lines. Loses 1: trust boundaries in the design are listed but not drawn. |
| Working implementation | 24 | Seeds 314 and 2718 (FAKE) both pass with the same `probe.py`; Mission 13 `PASS`; sign-off with its check output; WSL2 and Python 3.12 (FAKE) recorded. Loses 1: the fresh seed's output is summarized, not kept. |
| Meaningful tests | 22 | Fresh seed, every negative item named as deliberately not reported, the review-date expiry case shown. Loses 3: the never-tested backup is mentioned in the plan but not in the tests table. |
| Security reasoning | 17 | Severity and fix argued per finding; RTO worked by hand through the restore order. Loses 3: the budget choice names its cost but not the risk it leaves. |
| Communication | 9 | Four-section report, plan for Dana, sign-off in place, link line, demonstration. Loses 1: the README does not say which report the classmate should open first. |
| Total | 91 | |

**Weak submission (FAKE), 30 of 100: well under the 80+ aim.** Hal Ito (FAKE) passed one Mission 23 seed and wrote the rest as a design essay.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 6 | Titled "Deployed secure AWS infrastructure", but nothing was deployed and no account was used. That claim has to go before anything is published. |
| Working implementation | 10 | One seed's pass for Mission 23; Mission 13 `answer.json` with no `PASS`; no Part C. |
| Meaningful tests | 6 | Reported the public HTTPS rule and the `BoolIfExists` deny as findings, the shortcuts Mission 23 warns about, and never tried a fresh seed. |
| Security reasoning | 5 | Every finding rated High with the same one-line fix; RTO copied from the checker. |
| Communication | 3 | Report has extra sections; no recovery plan; no sign-off; no demonstration. |
| Total | 30 | |

The false deployment claim is the first fix. After that, the fresh seed and the deliberately left-out items are where the points are.
