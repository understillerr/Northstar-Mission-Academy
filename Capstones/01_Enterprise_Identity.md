# Portfolio package 1: Enterprise Active Directory lab

Prerequisites: [Mission 10: Stop a departed contractor from keeping access](../Lessons/10_Identity_and_access/99_Mission.md) and [Mission 11: Build a small Active Directory lab and close its weakest attack path](../Lessons/11_Enterprise_directories/99_Mission.md). Each lists the lessons it builds on under "Before you start".

A portfolio package collects work you have already finished and shows it to a reader as one project. It asks for almost nothing new: here, one page that looks back. New work is what the capstones are for. The [portfolio playbook](00_Portfolio_Playbook.md) helps you choose. Keep data synthetic or lab-only and follow the [safe lab setup guide](../Reference_Library/Orientation/01_Safe_Lab_Setup.md).

## Build brief

This package is not new work. It is Mission 10's leaver offboarding and Mission 11's directory work, packaged as one identity project: who can get in, how far a stolen account reaches, and what one real sign-in leaves behind. If both Missions are finished, the build is finished, and only Part C and the evidence list below are left. If either is unfinished, finish it there, not here.

Build estimate: Mission 10 says to plan two to three hours, and about half an hour more for its look back, task 7. Mission 11's briefing gives two to three hours, and about three hours for Part 2 on its own, most of it waiting for installs. Part C is new writing: plan about an hour. Packaging is extra and comes out of the time for writing up that the playbook plans.

Part A, the leaver ([Mission 10](../Lessons/10_Identity_and_access/99_Mission.md), tasks 1 to 7):

1. Tasks 1 and 2: inventory everywhere Mei Chen (`mchen`) appears, and separately everything that must survive.
2. Task 3: write the offboarding that produces `state-after.json`: account disabled and roles removed, sessions and refresh tokens deleted, every shared secret Mei knew rotated, Mei removed from the service account while the account stays enabled, external grants set inactive.
3. Task 4: run `python3 mission10.py check state state/state-after.json` until it prints `ALL CHECKS PASSED`.
4. Tasks 5 and 6: prove that only disabling the account fails the checker, and explain why the secrets Mei knew are rotated and `db-root-pw` is not.
5. Task 7: look back at the two weeks. Save the four answers of "After you close it" as `state/after.json` and run the same check until its last line says `Result: the offboarding holds, the four answers hold`.

Part B, the directory ([Mission 11](../Lessons/11_Enterprise_directories/99_Mission.md)):

1. Part 1, tasks 1 to 7: map the attack graph from your seed, break the shortest path to Tier 0 one real change at a time without removing a `must_keep` edge, run `python3 mission11.py check state state/fixes.json` until it prints `ALL CHECKS PASSED`, prove the two shortcuts fail, and judge the edges you left.
2. Part 2, tasks 8 to 14: build a Windows Server 2025 evaluation domain controller on VirtualBox's host-only network (the course's run used `192.168.56.10`, forest `ad.lab.test`, NetBIOS name `NSLAB`), add `jlee`, `kpatel` and the service account `svc-web`, set `svc-web` to AES only, join Win11-Eval, sign in once as `NSLAB\jlee`, and find the 4768, 4769 and 4624 events that sign-in left. Task 14 queries the directory from WSL2 and shows the domain controller refusing an unsigned simple bind. Use your own addresses.

Part C, the look back:

Mei left two weeks before anyone noticed. Closing the access ends the risk from today on. It doesn't say what happened in those two weeks. Write one page, `look-back.md`, headed **After you close it**, with these four answers:

1. **Was it used?** Name the period: from Mei's last working day to the minute you disabled the account. For each way in you found in Part A, name the log that would show its use: the identity provider's sign-in log for the account, the sessions and the refresh tokens; the Wi-Fi controller's log for the Wi-Fi passphrase; the log of the system that accepts the deploy key; the partner portal's own sign-in log for the external grant; the backup system's log for the service account. Mission 10 gives you none of these logs, so the right answer is "not known, and this log would show it". Don't invent a sign-in, and don't write "no" because you found nothing.
2. **What was exposed?** List what each way in could reach, the shared secrets by name included.
3. **What must be replaced or ended?** Part A did most of it. Add what it couldn't see: an account, a key, a sign-in factor or a grant that was made during those two weeks. Name the directory-change log you would search for them, and who does it.
4. **What can't be known?** At least one question that stays open even with every log, such as whether somebody else was told a shared passphrase.

For Part B, add two sentences to the same page: which account could have used the shortest path to Tier 0 before you broke it, and which domain controller events you would search for past use of it. In Mission 11 Part 1 the directory is a generated model, so "not known" is the answer there too.

If you finished Mission 10 with its four answers in `after.json`, start from those and write them out for a reader.

Label each part for what it is. Mission 10 and Mission 11 Part 1 run on generated models; nothing in them touches a real directory. Mission 11 Part 2 is a real domain, and it is detection and hardening only: nothing in it attacks the domain, requests tickets to crack or dumps credentials.

No VM: Mission 10 and Mission 11 Part 1 are pure Python and run in WSL2. Mission 11 Part 2 needs at least 16 GB of RAM; without it, its "If your computer can't run a VM" section has you analyze the course's recorded outputs. If you take that route, the project is a model and a reading of someone else's domain, not your own AD lab. Say so in the first line of the README.

## Required evidence

From Part A: the items Mission 10 lists under "What to hand in": your seed, the two inventories, the offboarding script and its `ALL CHECKS PASSED` output, the naive-approach failures with your explanation, the four answers of its tasks, two evidence notes, the executive summary and `after.json`, the four answers of "After you close it", with the last line of its check. If you finished Mission 10 before that section existed, `after.json` is the only new file.

From Part B: the items Mission 11 lists under "What to hand in": for Part 1 your seed, map, rounds with the real Active Directory change for each removed edge, `fixes.json` and its `ALL CHECKS PASSED` output, the two shortcut results, the four answers, two evidence notes and the executive summary; for Part 2 the build notes with the three traps from task 8, the task 11 inventory and audit-policy output with your sentence on what the AES change does and does not do, the join output, your own event tables from tasks 13 and 14, and the one-page note for the security lead.

From Part C: `look-back.md`, with the period, the logs, the secrets and at least one thing that can't be known. Keep it in `module-10`.

Both Missions already have you build a `module-10` and a `module-11` portfolio folder. Do not make a second copy. In `module-11`'s README, add one line under "What it is" that names `module-10` as the first half of this package.

## Portfolio rubric (100 points)

- Scope and architecture: 20. Clear assets, trust boundaries, and authorization.
- Working implementation or accurately labeled simulation: 25. Reproducible steps and observed results.
- Meaningful tests: 25. Positive, negative, boundary, and failure cases.
- Security reasoning: 20. Evidence, tradeoffs, limitations, and recovery.
- Communication: 10. Readable README and a three-minute demonstration.

Neither Mission has a 100-point rubric, so this is the course's general one. For Meaningful tests, the two checkers already give you most of it: the `ALL CHECKS PASSED` runs are the positive cases, the naive offboarding and the two Mission 11 shortcuts are the negative cases, and the `must_keep` edges and the access that had to survive are the boundary. A passing checker is not the score: score each line from your notes.

Aim for 80+, with no unsafe scope and no claim of a domain you did not build. Ask a classmate to reproduce one checker run from your seed using only your README. Before publishing, remove credentials (the lab password, any left-over answer file), personal information, your own VM addresses and machine names. Publication is your separate decision; this course does not upload anything.

## Scoring guide

Use this with the rubric above. Score each line at the level its evidence reaches in your write-up; when a line sits between two levels, take the lower. Evidence means a file, an output or a sentence in the project folder, not something you remember doing. A line with no evidence scores 0.

| Line (points) | Full: 90% of the line or more | Partial: 50 to 89% | Low: under 50% |
|---|---|---|---|
| Scope and architecture (20) | The README names both halves (`module-10`, the leaver, and `module-11`, the directory), labels Mission 10 and Mission 11 Part 1 as generated models and Part 2 as a real lab domain on a host-only network, and says Part 2 is detection and hardening only. A no-VM route says so in the first line. | Both halves are described, but the labels are missing or vague: a reader can't tell which part touched a real directory. | No scope statement, or a claim of a domain the evidence does not show. |
| Working implementation or accurately labeled simulation (25) | Both seeds recorded; both checkers' `ALL CHECKS PASSED` output; for Part 2 the build notes with the three task 8 traps, the join output and your own event tables from tasks 13 and 14; a classmate reproduced one checker run from your seed using only the README. | The checker runs are there, but a seed or a step is missing so nobody could repeat them; or Part 2 rests on the course's recorded outputs and is labeled that way. | Outputs pasted with no seed, or Part 2 claimed without its event tables. |
| Meaningful tests (25) | Positive: both `ALL CHECKS PASSED` runs. Negative: the disable-only offboarding failing the Mission 10 checker and both Mission 11 shortcuts failing. Boundary: the `must_keep` edges and the access that had to survive, shown kept. Each case has its output. | The positive runs plus one kind of negative or boundary case. | Only the passing runs, or none. |
| Security reasoning (20) | Explains why every shared secret `mchen` knew is rotated and `db-root-pw` is not, judges each edge left in the graph, says what the AES-only change on `svc-web` does and does not do, and names what the project cannot show. The look back names the two weeks, a log for each way in, what was exposed, and at least one thing that can't be known. Without a look back this line can't score more than 10. | Reasons given for some changes, or not tied to the evidence that supports them. Or the look back is there, but it names no logs or no period. | Changes listed with no reasons, no look back, or a look back that claims a use or a "no" that no log shows. |
| Communication (10) | A reader who never saw the Missions can follow the README; `module-11`'s README names `module-10` as the first half; a three-minute demonstration; the lab password, left-over answer files, your VM addresses and machine names are gone. | A usable README, but no demonstration or no link line between the two folders. | A reader can't tell what was built or how to check it. |

## Worked examples (FAKE data)

Both submissions below are made up for this page. Their seeds, names, counts and scores are invented to show how the rubric reads evidence; none of it is output from a real run, and none of it should be copied into your own README.

**Strong submission (FAKE), 90 of 100: meets the 80+ aim.** Ana Ruiz (FAKE) finished both Missions and built Part 2 on her own VM.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 18 | Both halves named and labeled, Part 2 marked detection and hardening only. Loses 2: the host-only network is named but the README never says why it keeps the domain off the home network. |
| Working implementation | 23 | Seeds 51713 (Mission 10) and 2207 (Mission 11) recorded with both `ALL CHECKS PASSED` outputs; a classmate repeated the Mission 10 run. Loses 2: the Part 2 build notes give two of the three task 8 traps. |
| Meaningful tests | 24 | Positive, negative (disable-only fails, both shortcuts fail) and boundary cases, each with output. Loses 1: the `must_keep` edges are listed but their survival is asserted, not shown. |
| Security reasoning | 16 | Clear on the rotations and on `db-root-pw`, and the AES sentence says what it does not stop. The look back says that use of the account between the leaving date and the day it was disabled can't be known from the files, and names the sign-in log that would show it. Loses 4: only two of the edges left in the graph are judged. |
| Communication | 9 | Readable cold, link line present, demonstration recorded, secrets removed. Loses 1: the evidence table has no dates. |
| Total | 90 | |

**Weak submission (FAKE), 27 of 100: well under the 80+ aim.** Ben Cole (FAKE) ran Mission 10 and wrote up the rest from memory.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 6 | The README says "built an Active Directory domain" but never says which parts are generated models, and Part 2's event tables are missing, so the domain claim is unsupported. |
| Working implementation | 9 | One `ALL CHECKS PASSED` output for Mission 10 with no seed; no Mission 11 checker output. |
| Meaningful tests | 5 | Only the passing run. No disable-only failure, no shortcut results, no boundary case. |
| Security reasoning | 4 | "Disabled the account and changed the passwords" with no reason why `db-root-pw` was left alone. The README says "nobody used the account", and no log shows that. |
| Communication | 3 | No demonstration, no link line, and the lab password is still in a notes file. |
| Total | 27 | |

The fix order: first take out the claim of a domain he did not show and remove the lab password (both matter before any score does), then add the seeds and the negative cases, which are worth the most points for the least work, then write the look back and replace "nobody used the account" with "not known".
