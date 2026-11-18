# Capstone 1: Enterprise Active Directory lab

Prerequisites: [Mission 10: Stop a departed contractor from keeping access](../08_Lessons/10_Identity_and_access/99_Mission.md) and [Mission 11: Build a small Active Directory lab and close its weakest attack path](../08_Lessons/11_Enterprise_directories/99_Mission.md). Each lists the lessons it builds on under "Before you start".

Portfolio routes: choose two projects for the recommended route, or all six for the extended route. Any selected portfolio route adds one shared 12-hour polish/review block to its selected local build estimates. Use the build estimate below. Keep data synthetic or lab-only and follow the [safe lab setup guide](../05_Reference_Library/Orientation/01_Safe_Lab_Setup.md).

## Build brief

This capstone is not new work. It is Mission 10's leaver offboarding and Mission 11's directory work, packaged as one identity project: who can get in, how far a stolen account reaches, and what one real sign-in leaves behind. If both Missions are finished, the build is finished and only the evidence list below is left. If either is unfinished, finish it there, not here.

Build estimate: Mission 10 says to plan two to three hours. Mission 11's briefing gives two to three hours, and about three hours for Part 2 on its own, most of it waiting for installs. Packaging is extra and comes out of the shared polish block.

Part A, the leaver ([Mission 10](../08_Lessons/10_Identity_and_access/99_Mission.md), tasks 1 to 6):

1. Tasks 1 and 2: inventory everywhere mchen appears, and separately everything that must survive.
2. Task 3: write the offboarding that produces `state-after.json`: account disabled and roles removed, sessions and refresh tokens deleted, every shared secret mchen knew rotated, mchen removed from the service account while the account stays enabled, external grants set inactive.
3. Task 4: run `python3 mission10.py check state state/state-after.json` until it prints `ALL CHECKS PASSED`.
4. Tasks 5 and 6: prove that only disabling the account fails the checker, and explain why the secrets mchen knew are rotated and `db-root-pw` is not.

Part B, the directory ([Mission 11](../08_Lessons/11_Enterprise_directories/99_Mission.md)):

1. Part 1, tasks 1 to 7: map the attack graph from your seed, break the shortest path to Tier 0 one real change at a time without removing a `must_keep` edge, run `python3 mission11.py check state state/fixes.json` until it prints `ALL CHECKS PASSED`, prove the two shortcuts fail, and judge the edges you left.
2. Part 2, tasks 8 to 14: build a Windows Server 2025 evaluation domain controller on VirtualBox's host-only network (the course's run used `192.168.56.10`, forest `ad.lab.test`, NetBIOS name `NSLAB`), add `jlee`, `kpatel` and the service account `svc-web`, set `svc-web` to AES only, join Win11-Eval, sign in once as `NSLAB\jlee`, and find the 4768, 4769 and 4624 events that sign-in left. Task 14 queries the directory from WSL2 and shows the domain controller refusing an unsigned simple bind. Use your own addresses.

Label each part for what it is. Mission 10 and Mission 11 Part 1 run on generated models; nothing in them touches a real directory. Mission 11 Part 2 is a real domain, and it is detection and hardening only: nothing in it attacks the domain, requests tickets to crack or dumps credentials.

No VM: Mission 10 and Mission 11 Part 1 are pure Python and run in WSL2. Mission 11 Part 2 needs at least 16 GB of RAM; without it, its "If your computer can't run a VM" section has you analyze the course's recorded outputs. If you take that route, the project is a model and a reading of someone else's domain, not your own AD lab. Say so in the first line of the README.

## Required evidence

From Part A: the items Mission 10 lists under "What to hand in": your seed, the two inventories, the offboarding script and its `ALL CHECKS PASSED` output, the naive-approach failures with your explanation, the four answers, two evidence notes and the executive summary.

From Part B: the items Mission 11 lists under "What to hand in": for Part 1 your seed, map, rounds with the real Active Directory change for each removed edge, `fixes.json` and its `ALL CHECKS PASSED` output, the two shortcut results, the four answers, two evidence notes and the executive summary; for Part 2 the build notes with the three traps from task 8, the task 11 inventory and audit-policy output with your sentence on what the AES change does and does not do, the join output, your own event tables from tasks 13 and 14, and the one-page note for the security lead.

Both Missions already have you build a `module-10` and a `module-11` portfolio folder. Do not make a second copy. In `module-11`'s README, add one line under "What it is" that names `module-10` as the first half of this capstone.

## Portfolio rubric (100 points)

- Scope and architecture: 20. Clear assets, trust boundaries, and authorization.
- Working implementation or accurately labeled simulation: 25. Reproducible steps and observed results.
- Meaningful tests: 25. Positive, negative, boundary, and failure cases.
- Security reasoning: 20. Evidence, tradeoffs, limitations, and recovery.
- Communication: 10. Readable README and a three-minute demonstration.

Neither Mission has a 100-point rubric, so this is the course's general one. For Meaningful tests, the two checkers already give you most of it: the `ALL CHECKS PASSED` runs are the positive cases, the naive offboarding and the two Mission 11 shortcuts are the negative cases, and the `must_keep` edges and the access that had to survive are the boundary. A passing checker is not the score: score each line from your notes.

Aim for 80+, with no unsafe scope and no claim of a domain you did not build. Ask a classmate to reproduce one checker run from your seed using only your README. Before publishing, remove credentials (the lab password, any left-over answer file), personal information, your own VM addresses and machine names. Publication is your separate decision; this course does not upload anything.
