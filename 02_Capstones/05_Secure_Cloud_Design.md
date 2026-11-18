# Capstone 5: Secure cloud infrastructure

Prerequisites: [Mission 23: Review a cloud design before it is deployed](../08_Lessons/23_Cloud_security/99_Mission.md), [Mission 13: Make a secure design measurable and recoverable](../08_Lessons/13_Security_architecture_and_resilience/99_Mission.md) and the Try it in [Lesson 23.7: Cloud incident response and cleanup](../08_Lessons/23_Cloud_security/23-07_cloud-ir.md). Each Mission lists the lessons it builds on under "Before you start".

Portfolio routes: choose two projects for the recommended route, or all six for the extended route. Any selected portfolio route adds one shared 12-hour polish/review block to its selected local build estimates. Use the build estimate below. Keep data synthetic and follow the [safe lab setup guide](../05_Reference_Library/Orientation/01_Safe_Lab_Setup.md).

## Build brief

This capstone is not new work. It is Mission 23's cloud design review, Mission 13's recovery plan and the cost and teardown parts of Lesson 23.7's Try it, packaged as one cloud infrastructure project: find every place a planned cloud design breaks its baseline without flagging what is allowed, prove the services can come back within their targets for a set budget, and show how spend is watched and how a teardown is verified. If both Missions and the Try it are finished, the build is finished and only the evidence list below is left. If one is unfinished, finish it there, not here.

Build estimate: Mission 13 says to plan two to three hours. Mission 23 gives no estimate. Lesson 23.7's Try it says about 25 minutes. Packaging is extra and comes out of the shared polish block.

Part A, the design review ([Mission 23](../08_Lessons/23_Cloud_security/99_Mission.md), tasks 1 to 7):

1. Task 1: make the design package from a seed, read `baseline.json` and `decisions.json` first, note the review date and mark each decision active or expired.
2. Tasks 2 to 5: write `submission/probe.py`, which prints one JSON object with `findings` and `report`. Each finding has `file`, `path`, `class`, `severity`, `reason` and `fix`, and its path points at the exact item the baseline rule names. Skip an item only if an active decision names its file and path, report an item whose decision has expired, and never copy a secret value into the output.
3. Task 6: write the report with exactly four sections in order: `Scope`, `Findings`, `Approved deviations` and `Limits`.
4. Task 7: run `python3 mission23.py check state submission` until it passes, then make a fresh package from another seed and check it without changing your code.

Part B, recovery ([Mission 13](../08_Lessons/13_Security_architecture_and_resilience/99_Mission.md), tasks 1 to 8):

1. Tasks 1 to 3: read the service catalog, mark which copies survive the incident, work out the restore order with `tsort`, and calculate each service's achieved RPO and which services have no protected copy.
2. Tasks 4 and 5: calculate achieved RTO yourself through the restore order, then name every unmet requirement of each critical service that is not ready, and for each RTO problem the service whose restore time you would cut.
3. Tasks 6 and 7: choose fixes from the priced list so every critical service is ready at or under your budget, and run `python3 mission13.py check state answer.json` until it prints `PASS`.
4. Task 8: write `recovery-plan.md` for Dana.

Part C, spend and teardown ([Lesson 23.7](../08_Lessons/23_Cloud_security/23-07_cloud-ir.md), Try it Parts 3 and 5):

1. Part 3: run the cost check on the added December 12 day and explain what the fixed threshold misses.
2. Part 5: run the teardown check on `inventory-final.json` and write the two- or three-sentence teardown sign-off for pwalsh.

Label each part for what it is. Mission 23 is a static review of JSON descriptions: nothing is deployed, no cloud account is used and no network call is made. Mission 13's catalog and the Try it's billing and inventory files are made-up data. Nothing in this capstone is a live deployment.

No VM is needed. Mission 23, Mission 13 and the Try it all run in WSL2 Ubuntu with Python 3, and Mission 13 also uses `jq` and `tsort`. Native Windows Python cannot run Mission 23's checker; if neither WSL2 nor a VM is available, follow Mission 23's "If your computer can't run a VM" section and label that part as reviewed by hand, not checked. Record which system and Python version you used, because Mission 13's catalog for a given seed can differ between Python versions.

## Required evidence

From Part A: the items Mission 23 lists under "What to hand in": `submission/probe.py`, the `checked-findings.json` and `checked-report.md` the checker writes after a pass, and the short note for pwalsh. Add the seeds you used and the check output for both the first and the fresh seed.

From Part B: the items Mission 13 lists under "What to hand in": `answer.json` and the `PASS` output; your own RTO working; your notes from tasks 1, 3, 5 and 6; `recovery-plan.md`; and the paragraph on the trap.

From Part C: your answer to Part 3 and the Part 5 teardown sign-off with the check output it rests on.

Both Missions already have you build a `module-23` and a `module-13` portfolio folder. Do not make a second copy. Put the Part C answer and sign-off in `module-23` as `teardown-signoff.md`, and in `module-23`'s README add one line under "What it is" that names `module-13` as the recovery half of this capstone.

## Portfolio rubric (100 points)

- Scope and architecture: 20. Clear assets, trust boundaries, and authorization.
- Working implementation or accurately labeled simulation: 25. Reproducible steps and observed results.
- Meaningful tests: 25. Positive, negative, boundary, and failure cases.
- Security reasoning: 20. Evidence, tradeoffs, limitations, and recovery.
- Communication: 10. Readable README and a three-minute demonstration.

Neither Mission has a 100-point rubric, so this is the course's general one. For Meaningful tests, the Missions already give you most of it: the passing checks on both Missions are the positive cases; the items that look risky but are not findings (the public HTTPS rule, the `BoolIfExists` MFA deny, the read-only `Describe` wildcard, the snapshot shared with one named account, the `_ref` key and the items an active decision covers) are the negative cases, and the shortcuts under Mission 23's "Check your work" show what reporting them costs; a decision that expires on the review date itself, an expired decision, a frequent copy on the same host and a backup that was never restore-tested are the boundary and failure cases; and Mission 23's fresh seed is the test your reviewer was not written against. A passing checker is not the score: Mission 23's checker grades locations and classes, not your severities, reasons and fixes, so score each line from your notes.

Aim for 80+, with no unsafe scope and no claim of a deployment, cloud account or live check you did not make. Ask a classmate to make a Mission 23 package from a seed you name and get a pass from your `probe.py` using only your README. Before publishing, remove credentials, personal information, generated packages and raw device identifiers. Publication is your separate decision; this course does not upload anything.
