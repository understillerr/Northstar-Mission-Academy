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
