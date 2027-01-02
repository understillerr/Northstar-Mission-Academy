# Authoring workspace (not learner-facing)

Source and tooling for rebuilding Northstar Mission Academy. Learners never need this folder.

## lessons/
Lesson source in Markdown, one file per lesson, following the Lesson Standard:
`lessons/<module folder>/<file id>-<lesson id>.md` with YAML front matter (id, title, module, uses, concepts, minutes, status, verified).
In a Try it part the app folds a plain `text` block that follows a command, so that the learner guesses the output first. Write the fence as ` ```text keep-open ` when the block is input the learner has to read before they can answer, such as a log or a capture, and it stays in view.
Cross-lesson links use `[text](lesson:<id>)`; the build pipeline (not written yet) must resolve them to real file links.

## The Northstar cast
Six logins come back all through the course. Each one is one person, with one role and one pronoun. Don't give a cast login to anyone else.

| Login | Person | Pronoun | Role |
|---|---|---|---|
| `dana` | Dana | she | Research lead; owns the research data |
| `jlee` | Jordan Lee | they | Security analyst (SOC) |
| `jdoe` | Joe Doe | he | IT administrator; runs the portal and wrote much of its code |
| `pwalsh` | Pat Walsh | she | Security lead; runs incidents, the risk register and exceptions |
| `mpatel` | Maya Patel | she | Researcher in Dana's group |
| `tgray` | Theo Gray | he | Researcher in the marine group |

Supporting: `avega` Ana Vega (she, junior analyst, from March 2027), `mchen` Mei Chen (she, contract scientist), `kokafor` Kofi Okafor (he, runs the Cold Store), `rmorales` Rosa Morales (she, legal), `mallory` Mallory (she, the attacker's account in Module 21).

Module 0 help desk names, used only there: `kosei` Kosei, `lnovak` Lena Novak, `rpatel` Ravi Patel, `mkhan` Mina Khan, `dlopez` Diego Lopez, `tnguyen` Tam Nguyen, `jfarah` Jamila Farah, `bchen` Ben Chen, `dmorales` Diana Morales.

How to write them:
- First mention on a page: Jordan Lee (`jlee`). After that: Jordan.
- When you mean the account and not the person ("signed in as", "the ... account", a table cell, a value in output), write the login in code: `jlee`.
- Never start a sentence with a login, and never write a login in prose outside code.
- Admin accounts such as `jdoe-t0` are accounts, so they are always in code.
- `tools/build/test_lessons.py` checks for bare logins.

## The incident
`CASE.md` holds the facts of the Northstar case: who made each account, service, task and file, its state after each module, the clock and the open questions. Read it before you write or review anything that names one of them.

## cases/
Unguided cases (audit R-23): `cases.json` (place in the course and the tracks, time, lessons needed), `<id>.md` (the learner's page: it names no lesson, no step and no number of findings) and `<id>.key` (the answer key, sealed).
This repository is public, so a key never lies here in plain words. Sealed means encoded, not encrypted: it keeps a key out of sight, out of searches and out of the page until an answer is handed in, and no more. The plain keys, the sources and the fact checks stay with the facilitator files outside this repository.
- `tools/build/caselib.py`: the rules for pages, keys and places; the build runs them. `--seal ID key.json` checks a plain key and writes the sealed one, `--open ID` prints it.
- `caselib.STRETCH`: the most lesson hours a track may go without a checked piece of work. It may only go down.
- Every new or changed case is solved blind by somebody who did not write it, before the key counts.

## tools/curriculum/
- `case_names.py`: lists every place of the names in `CASE.md`, quizzes, pictures and lab generators included, for comparison by hand.
- `curriculum_map.py`: v2 source map (missions, topics, cards, new concepts, splits). THE source of the map: add or change a lesson here.
- `restructure.py`: turns v2 into v3 (Parts > Modules > Lessons, permanent slugs). Run: `python restructure.py` -> writes `curriculum_v3.json`. `python restructure.py --check` compares and writes nothing; test_all runs it, so a hand edit of curriculum_v3.json fails the map check.
- `slugs.json`: short slug overrides used by restructure.py.
- `check_v3.py`: validates curriculum_v3.json against `inventory.json` (every existing concept card placed exactly once, `uses` only point backward, numbering correct). Run after any map change; must print MAP VALID.
- `inventory.json`: the 61 old lessons and their 377 concept cards, extracted from the original course.
- `curriculum_v3.json`: current generated map. Do not edit it by hand (fixed November 15, 2026: the generator reproduces it byte for byte again).

- `ABILITY_OF` at the end of `curriculum_map.py`: the ability each lesson serves, keyed by lesson id, one main ability and at most one more. `ABILITY_LOOSE` names the few lessons about the learner's own path, which fit none well.

### What a finisher must be able to do (MF-269)
`build/abilities.json` lists the abilities, edited by hand. Each has one proof: the Mission or capstone that asks for it without printed steps, with the numbers of the tasks that do, or `none` with the reason. A page that prints every command is not a proof. Never change an ability id: other files name it. `tools/build/abilitylib.py` checks the file and the lessons for `check_v3.py` and `build.py`. A lesson without an ability or listed twice, an ability without a lesson, and a proof or task that is gone are errors. An ability without a proof is a warning that names it. `build.py` writes the learner's page `Lessons/00_Abilities.md` from it.

### Before you add a lesson: three questions (MF-280)
Write one line for each in the comment above the lesson's entry in `curriculum_map.py`. Without all three answers, don't add the lesson. A chapter in a book or a topic on a list is not an answer.
1. Which ability in `build/abilities.json` does it serve?
2. Which Mission or capstone task will use it?
3. Which lesson does it replace, or why is it worth the learner's hours?

## tools/render/
- `mdrender.py`: Markdown -> HTML matching the app's embedded doc HTML (validated on 216 of 255 existing docs). `render(markdown_text, doc_dir)`.

## tools/phase1/
Phase 1 fix scripts, already applied to this course. Kept for reference: `phase1.py` (applies fixes), `content.py`, `flashcard_purposes.json`, `verify.py` (18 checks).

## App data format notes
- `App/academy-data.js` = `const ACADEMY = {json};` + CRLF, json.dumps(ensure_ascii=False, default separators).
- Docs keyed by `.html` path with title, text (LF markdown), html. Old paths map through `documentAliases`.
- Answer files must match `/\d+_Answers\.html/` (named `99_Answers.md`).
- `Content_Source_Hashes.json` = sha256 of LF-normalized markdown. `SHA256_Manifest.json`: indent 2, CRLF, no trailing newline. Markdown files use CRLF.

## tools/build/
One command does everything: `python test_all.py` (map, lessons, render, package, content, app, release, page). Exit code 0 means ready to ship. The page step opens the app in jsdom (`app_dom_smoke.js`, `app_keep_smoke.js`, `app_tables_dom_smoke.js`, shared part `page_run.js`) and needs Node.js and, once per clone and after a change of `package-lock.json`, `npm ci` in `tools/build`.
- `skeleton.py`: creates one authoring folder per module from the map. Safe to rerun.
- `build.py [--check]`: lessons -> `Lessons/<NN_Module_title>/<file-id>_<slug>.md` (CRLF) + module overviews + `Lessons/00_Course_map.md`, the docs in `academy-data.js`, `Content_Source_Hashes.json`, and the manifest entries it owns (Lessons, app data, hashes, `academy.js`, `search-experience.js`). `--check` writes nothing.
- `build.py --release DEST` (S6): writes a separate learner package to DEST (outside the course folder, empty or new) with only the lessons whose front-matter `status` is `reviewed` or `published`. Other lessons stay in the course map as "not yet released", links to them (also from capstones and other copied pages) become plain text, their quizzes and glossary terms are left out, a module test ships only when its whole module is released, learner files (progress.json, hand-ins, App/Local) are not copied. Exit 3, nothing written, while no lesson is reviewed or published. The working folder is never written. test_all step 7 (`test_release.py`) checks both paths in scratch folders under the home folder. Phase 4 P0 added fixture tests that keep working after real lessons are reviewed: a standalone copy under the home folder (statuses set in the copy only) checks the refusal with every lesson draft and a whole Module 1 release (7 lessons, Mission, module test, app pure-function tests on the release), and prints a REPORT line (not a failure) of em dashes in copied Reference_Library pages.
- `sign_release.py DEST` (December 11, 2026): run after every `build.py --release DEST`. Copies `_authoring/signing/Check_Download.ps1` into `DEST/App/Verification`, writes `RELEASE-SHA256.txt` (every file's SHA256) and signs it with the SSH key `~/.ssh/northstar_signing` (`RELEASE-SHA256.txt.sig`, namespace `northstar-release`), then verifies it. Learners run `App\Verification\Check_Download.ps1` and compare the key fingerprint it prints with the one on the official download page (SHA256:pH1C/yT/U13tqks/WMR3rvPhaF/eEhiQY+pKMv5oO24). The same key signs this repo's commits (`commit.gpgsign` in `.git/config`). test_release `SignRelease` checks it with a throwaway key.
  - `[text](lesson:<id>)` becomes `[text](path) (Lesson N)`; a link to an unwritten lesson becomes plain text "text (Lesson N, not yet written)".
  - `build/lesson_paths.json` records every path a lesson has had; renumbered lessons keep old paths through `documentAliases`.
  - Never deletes files; stale files in Lessons are reported (exit code 2).
- `test_lessons.py`: tests of every lesson against the map, the Lesson Standard and the house style (class `HouseStyle`: American spelling, cast names, title links, one Try it layout, quiz wording). Run only the style checks with `test_lessons.py HouseStyle`.
- `review_status.py`: prints each module's Phase 4 review state (NOT STARTED, IN REVIEW, OPEN, FOR OWNER, READY, SIGNED OFF), derived from lesson statuses and `reviews/phase4/` records. Writes nothing. Added by the November 19, 2026 audit, with two ReviewRecords tests (sign-off order; VERIFY LATER must be none).
- `facts_due.py`: the perishable facts register (`reviews/facts-register.json`): sentences that go out of date on their own (newest KB, exam codes, draft standards, "as of" lines, end-of-support dates), the day each was checked and the day to look again. `python facts_due.py` reports what is due; `--seed` adds new ones; `--mark KEY` records a recheck. Writes nothing unless asked. Added November 20, 2026.
- `facts_due.py --fact ID` (January 1, 2027): every place where a fact about the outside world stands, with file and line. Run it before you correct a value; without an ID it lists all ids. The plain report also names the facts that are due. A due date never fails a test.
- `build/facts.json` (January 1, 2027): the facts about the outside world that the course states (newest versions, editions, exam codes, release dates), one entry each with value, source, day read and day of the next look. The format is explained at the top of `facts_due.py`.
- `test_facts.py` (January 1, 2027): compares every page, quiz, picture and data file with `build/facts.json`. A failure names the fact, the file, the line, the old and the right value, for all copies at once.
- `tracklib.py` and `tracks_select.py` (Phase 5, November 20, 2026): role tracks. `tracks_select.py` holds each track's list of lessons, in the order a learner reads them, and the texts of its page; running it writes `build/tracks.json`, `--check` compares and writes nothing. Since January 1, 2027 the lists are written by hand (Owner): a track is limited by minutes without Module 0 (`TRACK_LIMITS`), not by a number of lessons, and a lesson may come before its number when `moved` says why. What the page promises is checked by build.py with tracklib: a lesson named under "## Before you start" (or in `uses`) is **needed** and must be in the track and earlier, unless `build/prereq_marks.json` marks it `recall` (the page prints a reminder, under "**If you have not read one of these, this is enough to start:**") or `helpful` (the page works without it). So after changing a "Before you start" section, run a build; if it names a lesson a track skips, either add the lesson to the track, or judge the pair and add the mark and the reminder. A Mission is kept when the track holds every lesson it needs, by the same rule (marks under `mission-N`), and none comes after it. The build also fails for unknown or repeated lessons, Module 1 not first, a work role that Lesson 1.2 does not name, a project whose prerequisites the track does not reach, an ability (`build/abilities.json`) that no Mission of the track shows, and skipped-module notes out of step. It sums each track's minutes from the lessons' minutes lines and writes it into `App/course-v3.js`; the app shows it under Role tracks.
- `build/secplus_sy0-801.json` (Phase 5): the Security+ SY0-801 objective map, 27 objectives and 201 items from CompTIA's Exam Objectives Document Version 2.0, each with full, partial or none and the lesson sections that teach it. Edited by hand; build.py (tracklib.check_secplus) fails on an unknown lesson, a section heading the lesson does not have, a repeated number or a coverage word outside full, partial and none. The app shows it under Security+ map, gaps first. It is in the facts register (exam, manual, 90 days).
- `build/checkpoints/checkpoint-N.json` (Phase 5 step 3, November 20, 2026): four cumulative checkpoints, after Modules 7, 13, 19 and 28, 25 new questions each in the module-test question format (`"lesson"` names the lesson that teaches it). Format: `{"checkpoint": N, "after": "<module>", "questions": [...]}`. Kept out of `lessons/` because `quizlib.load_all` rejects any other JSON there. build.py validates them with `quizlib.load_checkpoints` (exactly 25; check_item rules; every lesson a written lesson in a module the checkpoint covers; no prompt equal, letters and digits only, to a lesson quiz, module test or other checkpoint prompt; at least 13 from the newest block with every one of its modules asked, at least 2 from each earlier block; every checkpoint in `quizlib.REQUIRED_CHECKPOINTS` present) and writes them into `App/course-v3.js` as `checkpoints`. The app shows a checkpoint row on the roadmap and a card on the page of the module it follows, and the quiz at `#checkpoint/N`; scores go to `progress.checkpoints`, practice only. A release ships a checkpoint only when every module it covers is released.
- `sync.cmd` (in `_authoring`): double-click to send your changes to GitHub (pull, show the changed files, ask for a note, commit, push). The course folder is a git clone of github.com/understillerr/Northstar-Mission-Academy since November 19, 2026; chats commit and push at the end of each session (handoff/HARD-RULES.txt).
- `tools/modelbox` (January 2, 2027): model answers of the capstones. They are in this public repo only as boxes (`.locked`), never in the open. `open_model.py` is the learner's opener: it wants every section of a report filled first. Each kit holds an exact copy. `modelbox.py` makes a box, opens one without a report, and packs or unpacks a folder. `sources/capstoneNN.locked` holds the generator, key, model and `NOTES.md` of a capstone: `python3 modelbox.py unpack sources/capstone08.locked FOLDER`, outside this folder, then follow its NOTES.md and pack it again. A lid, not a safe.
- `Capstones/`: a page titled "Portfolio package N" collects finished work; "Capstone N" asks for new work, and the app keeps them apart by that title. Numbers and file names never change, because saved write-ups use them. Review record: `reviews/capstones`.
- `lessonlib.py`: shared map, path and front-matter helpers (no third-party packages).
- App entry points: Portfolio page button "Course map (new lessons)"; search type "Lessons" covers Lessons.

## tools/lab/
Namespace lab helpers for writing networking lessons with real output and no root (`nslab.sh`, `pcapture.py`, `pcapture_vlan.py`). See `tools/lab/README.md`. Run output, venvs and scratch homes never go in this folder (use ~ on the device VM); the audit removed about 2 GB of old run output from the `*-wip` folders on November 19, 2026 (list in `reviews/audit-2026-11-19-backup/DELETED-lab-scratch.txt`).

## Quiz file format (Phase 3 S4; rules and validation in tools/build/quizlib.py)
Beside its lesson as `<file id>-<lesson id>.quiz.json`:
`{"lesson": "<id>", "sections": {"<## concept heading>": [2 or more questions]}, "tryit": {"Try it" or "Part N: label": [boxes]}}`
Module test as `<module folder>/module-test.json`: `{"module": "<number>", "questions": [question + "lesson": "<id>"]}`, every lesson covered.
Module test rewritten since January 2, 2027 (audit R-24): also `"revised": "<day>"`, which switches on the stricter checks of `quizlib.rewritten_problems`: option length gives nothing away, no lesson question comes back unmarked, lessons are mixed, and from Module 3 on the learner reads at least one excerpt. `"evidence": {"<id>": {"title", "text"}}` holds the excerpts (5 to 20 lines, at most 120 characters each); three or more questions in a row name one with `"evidence": "<id>"`. `"review": [...]` holds questions on lessons of earlier modules; the app shows them under the test, only those of the learner's track, without a score. `"again": true` marks a question that a lesson asked too. Who checked each test: `reviews/module-tests.txt`.
Question: `{"type": "choice", "prompt", "options": [3 to 5], "answer": <index>, "explanation"}` or `{"type": "fill", "prompt", "accepted": [2 or 3], "explanation"}`.
Try it box: choice or fill (auto-graded), `{"type": "format", "prompt", "pattern": "^...$", "example", "explanation"}` (format check, not scored) or `{"type": "self", "prompt", "expected", "explanation"}` (self-check, not scored).
build.py validates and embeds them in App/course-v3.js and fails on a bad file. Fill answers are compared with app.js normalize().
Try it Parts (S5 M3): every bold Part lead-in inside ## Try it is written `**Part N: label**` (letters allowed; an optional `(...)` and a full stop may follow the label inside the bold). The app shows each Part's boxes right after that Part. A lesson with Parts puts every box under its Part key; "Try it" is only for lessons without Parts. quizlib rejects any other lead-in form.
Presence (S5): every module in `quizlib.REQUIRED_MODULES` (now `['1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14', '15', '16', '17', '18', '19', '20', '21', '22', '23', '24', '25', '26', '27', '28', 'A', 'B']`) must have every lesson's quiz file and its module test; a missing one fails build.py, test_lessons.py and verify.py. Each S5 session appends its modules; never remove one. Part labels must use a colon (`**Part 1: ...**`); see Try it Parts above (since S5 M3 no lesson keeps its boxes under one `"Try it"` key when it has Parts).

Command comments (S5C): every module in `lessonlib.COMMENTED_MODULES` (now `['1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '13', '14', '15', '16', '17', '18', '19', '20', '21', '22', '23', '24', '25', '26', '27', '28', 'A', 'B']`) must have a plain-English comment line directly above every command in every bash/PowerShell block of each lesson and its mission.md (continuations, here-document bodies and bare closers like `done` or `}` excepted; one comment per command). A miss fails test_lessons.py and verify.py. Each S5C session appends its modules; never remove one.
