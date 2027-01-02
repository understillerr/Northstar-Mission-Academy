# Portfolio package 6: Application security assessment

Prerequisites: [Mission 21: Prevent one researcher from reading another researcher's record](../Lessons/21_Web_and_API_security/99_Mission.md) and [Mission 20: Protect Northstar's release pipeline and make a small change reviewable](../Lessons/20_Secure_development_and_supply_chain/99_Mission.md). Each lists the lessons it builds on under "Before you start".

A portfolio package collects work you have already finished and shows it to a reader as one project. It asks for nothing new; the capstones do. The [portfolio playbook](00_Portfolio_Playbook.md) helps you choose. Keep data synthetic and follow the [safe lab setup guide](../Reference_Library/Orientation/01_Safe_Lab_Setup.md).

## Build brief

This package is not new work. It is Mission 21's access-control assessment and Mission 20's release review, packaged as one application security project: find which routes of a record API break the written sharing rule, prove it from your own tests and the access log, fix the service so every route enforces the rule and nothing more, then fix a function that passes its own tests but not its requirement, and decide whether the release around it may ship. If both Missions are finished, the build is finished and only the evidence list below is left. If either is unfinished, finish it there, not here.

Build estimate: Mission 21 says to allow 60 to 90 minutes. Mission 20 says 95 to 145 minutes. Packaging is extra and comes out of the time for writing up that the playbook plans.

Part A, the assessment ([Mission 21](../Lessons/21_Web_and_API_security/99_Mission.md), tasks 1 to 6):

1. Task 1: make the case from a seed of your choice and check every file against `state/manifest.json`.
2. Task 2: write the expected authorization matrix from `policy.json` and `data.json`: every user against every record, including the administrator and records shared by name.
3. Task 3: run the supplied service on `127.0.0.1` and test every route (`records`, `export`, `v1`) with each user's fake session cookie and with none, until you know which routes return a record the rule forbids.
4. Task 4: list the access-log lines where a read returned 200 but the rule forbids it.
5. Task 5: write `submission/app.py` so every route enforces the rule in one place, refused reads return 404 (the version 1 route may return 410 to everyone), requests without a session get 401 and every allowed read still works. Run `python3 mission21.py check state submission` until it prints `RESULT: PASS`.
6. Task 6: write `submission/review.md`: root cause, how you tested, what you did not test, what the service should log and alert on, and a re-test request for the developers.

Part B, the patch and the release ([Mission 20](../Lessons/20_Secure_development_and_supply_chain/99_Mission.md), tasks 1 to 9):

1. Tasks 1 to 4: make and verify the case, review each pipeline job and the two non-production environments against `policy.json`, and find every commit that added the fake credential, in plain text or Base64.
2. Tasks 5 to 7: decide which build may be released from its digest and provenance, write a change record an approver other than the author can sign, and list what the retired service left behind.
3. Task 8: `src/counts.py` passes its supplied tests but not `count_rule`. Write a corrected `counts.py` and your own `test_counts.py` with tests that would have caught the bug, then run `python3 mission20.py check state submission` until its first line starts with `PASS`.
4. Task 9: answer the four questions of "After you close it" in `submission/after.json` and run the same check until its last line says that the four answers hold.

Label each part for what it is. Both Missions are seed-generated training cases with made-up users, records, sessions, commits and builds. Mission 21's service listens only on `127.0.0.1` on your own computer; testing anyone else's application needs written authorization first. Mission 20 touches no network and no real CI service.

No VM is needed. Both Missions need Python 3.10 or later and the standard library only, and Mission 21 also uses curl. Work in WSL2 Ubuntu as each Mission says, and follow each Mission's "If your computer can't run a VM" section if you work on Windows: Mission 21's check was not tested on Windows against a finished `app.py`, so fall back to WSL2 if it behaves differently. Record which system and Python version you used.

## Required evidence

From Part A: the items Mission 21 lists under "What to hand in": `findings.json` (`flawed_routes` and `unauthorized_reads`), the fixed `app.py` and `review.md`. Add your authorization matrix from task 2, the seed you used and the `RESULT: PASS` output of the check.

From Part B: the items Mission 20 lists under "What to hand in": `answer.json`, your corrected `counts.py` with your `test_counts.py` and why you chose its cases, `review.md` and `after.json`, the four answers of "After you close it". Add the seed and the whole output of the check, from `PASS` to its last line. If you finished Mission 20 before that section existed, `after.json` is the only new file, and it needs the newly made case.

Both Missions already have you build a `module-21` and a `module-20` portfolio folder. Do not make a second copy. In `module-21`'s README, add one line under "What it is" that names `module-20` as the second half of this package.

## Portfolio rubric (100 points)

- Scope and architecture: 20. Clear assets, trust boundaries, and authorization.
- Working implementation or accurately labeled simulation: 25. Reproducible steps and observed results.
- Meaningful tests: 25. Positive, negative, boundary, and failure cases.
- Security reasoning: 20. Evidence, tradeoffs, limitations, and recovery.
- Communication: 10. Readable README and a three-minute demonstration.

Neither Mission has a 100-point rubric, so this is the course's general one. For Meaningful tests, the two Missions already give you most of it: every allowed cell of your matrix still returning its record is the positive case; every refused cell returning 404, requests with no session returning 401 and the shortcuts under Mission 21's "Check your work" are the negative cases; the same record ID with a leading zero, the administrator's empty row and the boundaries, whitespace, signs and non-ASCII digits in `count_rule` are the boundary cases; and the supplied tests that pass on broken code are the failure case your own `test_counts.py` must not repeat. Both checkers use hidden requests or inputs, so they test what you did not write against. A passing checker is not the score: neither checker grades your `review.md`, your matrix or your tests, so score each line from your notes.

Aim for 80+, with no unsafe scope and no claim of testing an application you were not authorized to test. Ask a classmate to make a Mission 21 case from a seed you name and get `RESULT: PASS` from your `app.py` using only your README. Before publishing, remove credentials, personal information, generated cases and raw device identifiers. Publication is your separate decision; this course does not upload anything.

## Scoring guide

Use this with the rubric above. Score each line at the level its evidence reaches in your write-up; when a line sits between two levels, take the lower. Evidence means a file, an output or a sentence in the project folder, not something you remember doing. A line with no evidence scores 0.

| Line (points) | Full: 90% of the line or more | Partial: 50 to 89% | Low: under 50% |
|---|---|---|---|
| Scope and architecture (20) | Names both halves (`module-21`, the access-control assessment, and `module-20`, the patch and release), labels both as seed-generated training cases with made-up users, records, sessions, commits and builds, says the service listened only on `127.0.0.1`, and that testing anyone else's application needs written authorization. | Both halves described, but the authorization or localhost-only statement is missing. | A claim of testing an application you were not authorized to test, or no scope. |
| Working implementation or accurately labeled simulation (25) | `findings.json`, the fixed `app.py`, `review.md`, your authorization matrix and `RESULT: PASS` with the seed; `answer.json`, your corrected `counts.py` with `test_counts.py`, `after.json`, and the check's output from `PASS` to the line about the four answers, with the seed; system and Python version; a classmate got `RESULT: PASS` from a seed you named using the README alone. | Passing outputs present but a seed or the matrix missing. | Outputs with no way to repeat them. |
| Meaningful tests (25) | Positive: every allowed matrix cell still returns its record. Negative: every refused cell returns 404, no session returns 401, the shortcuts under Mission 21's "Check your work" fail. Boundary: the record ID with a leading zero, the administrator's empty row, and the boundaries, whitespace, signs and non-ASCII digits in `count_rule`. Failure: the supplied tests that pass on broken code, and why your `test_counts.py` does not repeat them. | The passing checks plus some negative cases, but no boundary cases in `test_counts.py`. | Only the checkers' word. |
| Security reasoning (20) | `review.md` gives the root cause, how you tested, what you did not test, what to log and alert on, and a re-test request; the release decision rests on digest and provenance; every commit with the fake credential found, plain or Base64. | A root cause, but untested areas or the release reasoning left out. | Fixes with no root cause. |
| Communication (10) | `module-21`'s README names `module-20` as the second half; a reader can follow both reviews; a three-minute demonstration; generated cases left out. | Usable, but no demonstration or no link line. | A reader can't tell what was found or fixed. |

## Worked examples (FAKE data)

Both submissions below are made up for this page. Their seeds, names, counts and scores are invented to show how the rubric reads evidence; none of it is output from a real run, and none of it should be copied into your own README.

**Strong submission (FAKE), 92 of 100: meets the 80+ aim.** Ivy Chen (FAKE) finished both Missions.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 18 | Both halves labeled training cases on `127.0.0.1`; authorization sentence present. Loses 2: the trust boundary between session cookie and route handler is described, not shown in the matrix. |
| Working implementation | 24 | Seeds 77 and 1204 (FAKE), matrix of 5 users by 12 records (FAKE), both passing outputs, Python 3.11 (FAKE); a classmate repeated Mission 21. Loses 1: the release `answer.json` is not explained in the README. |
| Meaningful tests | 24 | Allowed and refused cells both tested, 401 without a session, leading-zero ID, and seven `count_rule` boundary tests. Loses 1: non-ASCII digits are tested but not explained. |
| Security reasoning | 17 | Root cause in one place, untested areas named, log and alert advice specific. Loses 3: the Base64 commit is found, but the review does not say how the search covered encoded forms. |
| Communication | 9 | Link line and demonstration present. Loses 1: `review.md` and the README repeat each other. |
| Total | 92 | |

**Weak submission (FAKE), 29 of 100: well under the 80+ aim.** Jon Reyes (FAKE) patched each route by hand until the checker passed.

| Line | Score | Why |
|---|---|---|
| Scope and architecture | 5 | Says the method "works on any web API", with no authorization statement and no mention that the service was local only. |
| Working implementation | 9 | `RESULT: PASS` with no seed; no matrix; Mission 20 `counts.py` corrected but no `PASS`. |
| Meaningful tests | 7 | Checked that allowed reads work; never tested a refused cell or a request with no session; `test_counts.py` has two cases, both inside the range. |
| Security reasoning | 5 | "Added a check to each route": three copies of the same check, no root cause, nothing on what was not tested. |
| Communication | 3 | No link line, no demonstration. |
| Total | 29 | |

The rubric line that moves most here is Meaningful tests: the refused cells, the no-session case and real boundary tests for `count_rule`. Then put the authorization statement in the README.
