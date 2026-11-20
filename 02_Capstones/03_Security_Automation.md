# Capstone 3: Python security automation

Prerequisites: [Mission 8: Turn repetitive log review into a tested tool](../08_Lessons/08_Scripting_automation_and_version_control/99_Mission.md) and [Mission 15: Investigate a burst of failures followed by success, then write the detection](../08_Lessons/15_Detection_engineering/99_Mission.md). Each lists the lessons it builds on under "Before you start".

Portfolio routes: choose two projects for the recommended route, or all six for the extended route. Any selected portfolio route adds one shared 12-hour polish/review block to its selected local build estimates. Use the build estimate below. Keep data synthetic and follow the [safe lab setup guide](../05_Reference_Library/Orientation/01_Safe_Lab_Setup.md).

## Build brief

This capstone is not new work. It is Mission 8's log triage tool and Mission 15's sign-in detection, packaged as one automation project: turn a manual log chore into a tested, versioned tool, then turn a burst of failed sign-ins into a detection rule that is measured on data it was not written against. If both Missions are finished, the build is finished and only the evidence list below is left. If either is unfinished, finish it there, not here.

Build estimate: Mission 8 says to plan three to four hours. Mission 15 says two to three hours. Packaging is extra and comes out of the shared polish block.

Part A, the tool ([Mission 8](../08_Lessons/08_Scripting_automation_and_version_control/99_Mission.md), tasks 1 to 10):

1. Task 1: count failures per address by hand with the one-liner, and find at least two places where it is wrong and the log lines that cause each.
2. Tasks 2 and 3: start the Git repository with its `.gitignore`, then write the tests before the parser: `tests/sample-auth.log`, at least six of your own `unittest` tests including a named regression test, and the eleven supplied contract tests in `tests/test_contract.py`.
3. Tasks 4 and 5: build `logtriage.py` (deterministic JSON on stdout, the malformed count on stderr, exit codes 0, 1 and 2, the address taken from the last ` from ` on the line, no log text ever passed to a shell or `eval`), run it on your generated log and explain every difference from your hand count.
4. Tasks 6 and 7: add `--format csv` on a branch and merge it, and write `daily-review.sh`, which writes its report atomically and is shown to be idempotent with `cmp`.
5. Task 8: run `python3 ../mission8.py check ../data reports/review-<date>.json` until it prints `ALL CHECKS PASSED`, with a new test for every bug you fix.
6. Tasks 9 and 10: write the README (scope, usage, JSON fields, exit codes, tests, at least three limitations, license, the checksum of `mission8.py`), review your own history like a pull request, and package it with `git bundle`.

Part B, the detection ([Mission 15](../08_Lessons/15_Detection_engineering/99_Mission.md), tasks 1 to 7):

1. Tasks 1 to 3: sort the week's failure bursts into attack, service account, password spray, shared VPN address and ordinary mistyping, then investigate the attack: user, source, first failure, failure count, success time and what the attacker did next.
2. Tasks 4 and 5: write `rule.json` (`group_by`, `window_minutes`, `min_failures`, `require_success`), change one field at a time and record what each change does, and run `python3 mission15.py check state answer.json rule.json` until it prints `PASS`. The check scores the rule on a second week you never see: it must catch every attack there with a precision of at least 0.75.
3. Tasks 6 and 7: write `detection.md` in detection-as-code style, with the same logic as a KQL or SPL query, and a plan, not a run, for proving the rule with real sign-ins in an isolated lab.

Label each part for what it is. Both Missions run on data generated from a seed you choose. Nothing in either touches a network or a real system, and Mission 15's emulation is a written plan only.

No VM is needed. Both Missions are plain Python with no root and no network. Mission 8 also needs Git and Bash; on Windows without WSL2, Git for Windows supplies Git Bash. Follow each Mission's "If your computer can't run a VM" section and record which system and Python version you used, because a reviewer needs the same Python version to regenerate your Mission 8 log.

## Required evidence

From Part A: the items Mission 8 lists under "What to hand in": your seed, command, Python version and the line `make` printed; the repository bundle; your hand count against the tool's report with every difference explained; the passing checker output, the FAILs you fixed with their commits and the last lines of the test run; the idempotence evidence and ShellCheck result; the five answers; the evidence note; and the three-sentence executive summary.

From Part B: the items Mission 15 lists under "What to hand in": `answer.json`, `rule.json` and the `PASS` output of the check; your notes from tasks 2 and 4; `detection.md`; your emulation plan; and the paragraph on the trap that nearly caught you.

Both Missions already have you build a `module-08` and a `module-15` portfolio folder. Do not make a second copy. In `module-15`'s README, add one line under "What it is" that names `module-08` as the first half of this capstone.

## Portfolio rubric (100 points)

- Scope and architecture: 20. Clear assets, trust boundaries, and authorization.
- Working implementation or accurately labeled simulation: 25. Reproducible steps and observed results.
- Meaningful tests: 25. Positive, negative, boundary, and failure cases.
- Security reasoning: 20. Evidence, tradeoffs, limitations, and recovery.
- Communication: 10. Readable README and a three-minute demonstration.

Neither Mission has a 100-point rubric, so this is the course's general one. For Meaningful tests, the two Missions already give you most of it: your own tests, the contract tests and the passing checker run are the positive cases; the regression test for the line the one-liner miscounts and the weak rules under Mission 15's "Check your work" are the negative cases; a threshold under 1, the lower `--threshold` that flips the exit code, and the malformed and non-UTF-8 lines are the boundary and failure cases; and the unseen week is the test your rule was not tuned on. A passing checker is not the score: score each line from your notes.

Aim for 80+, with no unsafe scope and no claim of a tool run on real logs you were not authorized to read. Ask a classmate to regenerate your Mission 8 log from your seed, clone your bundle and get `ALL CHECKS PASSED` using only your README. Before publishing, remove credentials, personal information, generated logs and reports, and raw device identifiers. Publication is your separate decision; this course does not upload anything.

## Scoring guide

Use this with the rubric above. Score each line at the level its evidence reaches in your write-up; when a line sits between two levels, take the lower. Evidence means a file, an output or a sentence in the project folder, not something you remember doing. A line with no evidence scores 0.

| Line (points) | Full: 90% of the line or more | Partial: 50 to 89% | Low: under 50% |
|---|---|---|---|
| Scope and architecture (20) | Names both halves (`module-08`, the log triage tool, and `module-15`, the sign-in detection), says both run on seed-generated data with no network and no real system, and that Mission 15's emulation is a written plan only. | Both halves described, but the generated-data label or the emulation-is-a-plan label is missing. | A claim of a tool run on real logs, or no scope statement. |
| Working implementation or accurately labeled simulation (25) | Seed, command, Python version and the line `make` printed; the repository bundle; `ALL CHECKS PASSED` from Mission 8 and `PASS` from Mission 15 with `answer.json` and `rule.json`; a classmate regenerated your log from the seed, cloned the bundle and got `ALL CHECKS PASSED` from the README alone. | Passing outputs present, but the seed, Python version or bundle is missing, so the run can't be repeated. | Outputs pasted with no way to regenerate them. |
| Meaningful tests (25) | Positive: your own tests, the eleven contract tests and both passing checks. Negative: the regression test for the line the one-liner miscounts, and the weak rules under Mission 15's "Check your work". Boundary and failure: a threshold under 1, the lower `--threshold` that flips the exit code, malformed and non-UTF-8 lines. The unseen week is the test the rule was not tuned on. | Unit tests and the passing checks, but no regression test or no boundary cases. | Only the checker's word. |
| Security reasoning (20) | Every difference between the hand count and the tool explained; the one-field-at-a-time rule changes recorded with what each did; `detection.md` gives the logic as KQL or SPL; the trap paragraph and at least three limitations are honest. | Reasons given, but rule changes made several at once or differences left unexplained. | No reasoning beyond "the checker passed". |
| Communication (10) | The README covers scope, usage, JSON fields, exit codes, tests, limitations, license and the checksum of `mission8.py`; `module-15`'s README names `module-08` as the first half; a three-minute demonstration; generated logs and reports left out. | A usable README with one of those pieces missing. | A reader can't run the tool from the README. |

## Worked examples (FAKE data)

Both submissions below are made up for this page. Their seeds, names, counts and scores are invented to show how the rubric reads evidence; none of it is output from a real run, and none of it should be copied into your own README.

**Strong submission (FAKE), 91 of 100: meets the 80+ aim.** Eli Novak (FAKE) finished both Missions and packaged them.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 18 | Both halves named and labeled generated, emulation labeled a plan. Loses 2: no sentence on what the tool must never be pointed at. |
| Working implementation | 24 | Seed 9091 (FAKE), Python 3.12 (FAKE), bundle and both passing outputs; a classmate got `ALL CHECKS PASSED` from the README. Loses 1: the `make` line is copied but not its date. |
| Meaningful tests | 23 | Eight own tests including a named regression test, the eleven contract tests, a non-UTF-8 line and the threshold flip. Loses 2: no test with a threshold under 1. |
| Security reasoning | 17 | Both one-liner errors traced to their log lines; four rule changes recorded one at a time; KQL given. Loses 3: the limitations section repeats the README's scope instead of naming what the rule misses. |
| Communication | 9 | Complete README with checksum, link line and demonstration. Loses 1: the JSON field list omits the malformed count on standard error. |
| Total | 91 | |

**Weak submission (FAKE), 34 of 100: well under the 80+ aim.** Finn Shaw (FAKE) got the checkers green and stopped there.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 7 | Says "analyzes my school's auth logs", which the project never did and must not claim. Remove it; the data is generated. |
| Working implementation | 10 | `ALL CHECKS PASSED` for Mission 8 with no seed or Python version; Mission 15's `rule.json` with no `PASS` output. |
| Meaningful tests | 8 | The eleven contract tests only. None of his own, no regression test. |
| Security reasoning | 5 | Changed three rule fields at once until it passed, so nobody knows which change mattered. |
| Communication | 4 | README has usage only; no exit codes, no limitations, no license, no link line. |
| Total | 34 | |

A passing checker is not the score. The quickest real gains here are his own tests with a regression test (Meaningful tests) and redoing the rule changes one field at a time (Security reasoning).
