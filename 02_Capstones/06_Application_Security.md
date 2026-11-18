# Capstone 6: Application security assessment

Prerequisites: [Mission 21: Prevent one researcher from reading another researcher's record](../08_Lessons/21_Web_and_API_security/99_Mission.md) and [Mission 20: Protect Northstar's release pipeline and make a small change reviewable](../08_Lessons/20_Secure_development_and_supply_chain/99_Mission.md). Each lists the lessons it builds on under "Before you start".

Portfolio routes: choose two projects for the recommended route, or all six for the extended route. Any selected portfolio route adds one shared 12-hour polish/review block to its selected local build estimates. Use the build estimate below. Keep data synthetic and follow the [safe lab setup guide](../05_Reference_Library/Orientation/01_Safe_Lab_Setup.md).

## Build brief

This capstone is not new work. It is Mission 21's access-control assessment and Mission 20's release review, packaged as one application security project: find which routes of a record API break the written sharing rule, prove it from your own tests and the access log, fix the service so every route enforces the rule and nothing more, then fix a function that passes its own tests but not its requirement, and decide whether the release around it may ship. If both Missions are finished, the build is finished and only the evidence list below is left. If either is unfinished, finish it there, not here.

Build estimate: Mission 21 says to allow 60 to 90 minutes. Mission 20 says 75 to 120 minutes. Packaging is extra and comes out of the shared polish block.

Part A, the assessment ([Mission 21](../08_Lessons/21_Web_and_API_security/99_Mission.md), tasks 1 to 6):

1. Task 1: make the case from a seed of your choice and check every file against `state/manifest.json`.
2. Task 2: write the expected authorization matrix from `policy.json` and `data.json`: every user against every record, including the administrator and records shared by name.
3. Task 3: run the supplied service on `127.0.0.1` and test every route (`records`, `export`, `v1`) with each user's fake session cookie and with none, until you know which routes return a record the rule forbids.
4. Task 4: list the access-log lines where a read returned 200 but the rule forbids it.
5. Task 5: write `submission/app.py` so every route enforces the rule in one place, refused reads return 404 (the version 1 route may return 410 to everyone), requests without a session get 401 and every allowed read still works. Run `python3 mission21.py check state submission` until it prints `RESULT: PASS`.
6. Task 6: write `submission/review.md`: root cause, how you tested, what you did not test, what the service should log and alert on, and a re-test request for the developers.

Part B, the patch and the release ([Mission 20](../08_Lessons/20_Secure_development_and_supply_chain/99_Mission.md), tasks 1 to 8):

1. Tasks 1 to 4: make and verify the case, review each pipeline job and the two non-production environments against `policy.json`, and find every commit that added the fake credential, in plain text or Base64.
2. Tasks 5 to 7: decide which build may be released from its digest and provenance, write a change record an approver other than the author can sign, and list what the retired service left behind.
3. Task 8: `src/counts.py` passes its supplied tests but not `count_rule`. Write a corrected `counts.py` and your own `test_counts.py` with tests that would have caught the bug, then run `python3 mission20.py check state submission` until it prints `PASS`.

Label each part for what it is. Both Missions are seed-generated training cases with made-up users, records, sessions, commits and builds. Mission 21's service listens only on `127.0.0.1` on your own computer; testing anyone else's application needs written authorization first. Mission 20 touches no network and no real CI service.

No VM is needed. Both Missions need Python 3.10 or later and the standard library only, and Mission 21 also uses curl. Work in WSL2 Ubuntu as each Mission says, and follow each Mission's "If your computer can't run a VM" section if you work on Windows: Mission 21's check was not tested on Windows against a finished `app.py`, so fall back to WSL2 if it behaves differently. Record which system and Python version you used.

## Required evidence

From Part A: the items Mission 21 lists under "What to hand in": `findings.json` (`flawed_routes` and `unauthorized_reads`), the fixed `app.py` and `review.md`. Add your authorization matrix from task 2, the seed you used and the `RESULT: PASS` output of the check.

From Part B: the items Mission 20 lists under "What to hand in": `answer.json`, your corrected `counts.py` with your `test_counts.py` and why you chose its cases, and `review.md`. Add the seed and the `PASS` output of the check.

Both Missions already have you build a `module-21` and a `module-20` portfolio folder. Do not make a second copy. In `module-21`'s README, add one line under "What it is" that names `module-20` as the second half of this capstone.

## Portfolio rubric (100 points)

- Scope and architecture: 20. Clear assets, trust boundaries, and authorization.
- Working implementation or accurately labeled simulation: 25. Reproducible steps and observed results.
- Meaningful tests: 25. Positive, negative, boundary, and failure cases.
- Security reasoning: 20. Evidence, tradeoffs, limitations, and recovery.
- Communication: 10. Readable README and a three-minute demonstration.

Neither Mission has a 100-point rubric, so this is the course's general one. For Meaningful tests, the two Missions already give you most of it: every allowed cell of your matrix still returning its record is the positive case; every refused cell returning 404, requests with no session returning 401 and the shortcuts under Mission 21's "Check your work" are the negative cases; the same record ID with a leading zero, the administrator's empty row and the boundaries, whitespace, signs and non-ASCII digits in `count_rule` are the boundary cases; and the supplied tests that pass on broken code are the failure case your own `test_counts.py` must not repeat. Both checkers use hidden requests or inputs, so they test what you did not write against. A passing checker is not the score: neither checker grades your `review.md`, your matrix or your tests, so score each line from your notes.

Aim for 80+, with no unsafe scope and no claim of testing an application you were not authorized to test. Ask a classmate to make a Mission 21 case from a seed you name and get `RESULT: PASS` from your `app.py` using only your README. Before publishing, remove credentials, personal information, generated cases and raw device identifiers. Publication is your separate decision; this course does not upload anything.
