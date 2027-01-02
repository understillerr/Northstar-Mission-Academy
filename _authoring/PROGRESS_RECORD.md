# The progress record: every field and how two copies are joined

Read this before adding a field to what the app saves. The code is in `App/app.js`. A new field needs one line in each of
these places: `cleanX` (what is accepted), `copyProgress` (or the next click drops it), `fieldsOf` or the joining part of
`mergeCopies`, `topOrder`, and `LATE_FIELDS` with `lateText`, because older copies do not know it (see "Parts a copy does
not know").

The record is stored in the browser under `northstar-progress-v4` and in `My_Work\progress.json`. Its version stays 4.
Fields are only added, and every added field may be missing.

| Field | Holds | Two copies |
|---|---|---|
| `lessons.<slug>.read` | `true` | by place, with the common state of the last folder save |
| `lessons.<slug>.readOn` | time it was marked read | the earlier one |
| `lessons.<slug>.quiz`, `modules.<n>.test`, `checkpoints.<n>` | `best`, `last`, `attempts` | best: higher; last: the later one; attempts: higher |
| the same, `first` and `firstOn` | first result the app saw, and when | the earlier one; none when one side has a score without it, unless that is surely the same score |
| the same, `on` | time of `last` | goes with `last` |
| `lessons.<slug>.notes`, `.tables`, `modules.<n>.tables`, `.handin`, `.writeup`, `capstones`, `portfolio` | what the learner wrote | by place; a second text is kept under `kept`. A write-up text that Release 13 filled in by itself counts as not written. One that the learner typed here word for word ends with a line feed, a space and a line feed, which say so; no extra field |
| `modules.<n>.mission.attempts[]` | `seed`, `started`, `status` | joined; one attempt is its start time and seed |
| the same, `handed` and `undone` | time it was marked handed in, and unmarked | the side with the later mark counts |
| `modules.<n>.work.<attempt>` | `handin`, `tables`: the texts of an earlier attempt, moved here when the next one was started. `check`: what the learner copied from the checker, up to 300 characters. `<attempt>` is `<started>_<seed>`, or `draft` before the first attempt | by place, like notes |
| `modules.<n>.extra` | a score like `test`, for the questions on optional lessons | like `test` |
| `modules.<n>.rev` | the day (`revised`) of the questions that `since` belongs to. A `since` with another day does not count for the questions the test has now | the later day, with its `since` |
| `modules.<n>.since` | only for a module with questions on optional lessons: the best `test` since these are apart (January 2, 2027). Missing beside a `test` means that the score also held them, and the page says so. Since the tests were written again (`revised`), every such module has it too: the best score on the questions it has now | the higher one |
| `answers.<scope>.<question>` | `{ t }` a written answer or `{ v }` another one, `d: true` once submitted | see Answers below |
| `cards.<slug>.<term>` | `box` (0: missed, 1 to 5: known, back after 1, 3, 7, 21 and 60 days), `due` (a day), `on`. `<term>` is the hash of the term's text (`setCard`) | the later answer |
| `modules.<n>.aside` | module set aside with "I already know this module" (`on`: when, `off`: when it was undone) | the later mark counts |
| `settings`, `kept` | display (`theme`, `text`), track (`track`) and whether Module 0 is left out of it (`m0`: `out` or `in`), hours a week for the time estimates (`pace`: 1 to 60); texts kept from another copy | by place |
| `base` | the common state after the last folder save; `m` is the hash of `more` at that time | stays in this browser |
| `more` | in memory only: what `cleanProgress` left out. Never written under this name | joined; two different texts are both kept |
| `by`, `places`, `m` | in files and under `nma-progress-v4-late` only: the release that wrote the text (`r` orders releases; a working copy is the release plus 0.5), how far its places were moved, and the hash of what that copy did not know | not merged |

## Answers

- `scope` is a lesson's slug, `module:<number>`, `checkpoint:<number>` or `case:<id>`. A case has no score: it counts as handed in when all its answers have `d`.
- The questions on earlier modules under a module test are kept in the scope of that module, with `d` and no score.
- `question` is the hash of the question's type, text and options, and of the excerpt it reads if there is one. A changed question has no answer. A written answer to it
  is shown at the end of the lesson under "Answers to questions that changed". Moving a question moves nothing.
- A changed key or accepted answer does not change the hash: stored answers are graded again with the new key.
- A block counts as submitted when all its questions have `d`.
- Two copies that both changed a block: choices and short answers come from one copy as a whole, so no
  result appears that nobody submitted (`mergeBlocks`): the only side that changed them; else a submitted block before a
  draft, except a retry here of something already scored; else this browser's.
  Written answers are joined one by one like notes. Whether the block is submitted follows the copy its answers come from.
- When a merge completes a lesson that no copy could score alone, the merge stores the score (`fillScores`).
- Limits: 2,000 characters for a written answer, 300 for another typed one. Both are set on the boxes.

## Older copies of the course

Release 13 and older use the same browser record when they are opened as a file, and drop what they do not know. So the
newer fields are stored a second time under `northstar-progress-v4-parts`, and the main record says `parts: 1`. When that
mark is missing, an older copy wrote the record, and `readRecord` puts the newer fields back. The second copy also holds
the common state (`base`), the places of it that were already emptied (`gone`), and the list of scores and attempts
(`old`). Only Clear can take those away, so when none is left, nothing comes back. The mark and the second copy are
never exported.

Known limits: when an older copy cleared a record without any score or attempt and stored something else, the answers
come back, because dropping them on a guess would be worse. A text emptied in an older copy, or emptied here before an older
copy saved the folder, can come back at the next folder save. When an older copy took a test again, the first score goes.
When a hand-in was undone here and the same attempt is marked again in an older copy in another browser, the undo counts,
because the older copy writes no time. Two people typing in two tabs in the same instant can lose letters, as before.

## Modules set aside

`modules.<n>.aside` has the time in `on`. The undo keeps the entry and adds `off`, always later than `on`, so the undo wins
over an older copy that still says `on`. Nothing is marked read and the module never counts as complete. `settings.m0`
(`out`) is another switch: it takes Module 0 out of a followed track and its counts. The two cannot contradict each other:
bringing Module 0 back with either switch also clears the other one (`setAside`, `setM0`).

Exports and `progress.json` hold `aside` in the record. In the browser it stands only under its own key,
`nma-progress-v4-aside` (`asideText`), and `readRecord` puts it back; the later mark counts. The reason is the copies made
between Release 13 and January 1, 2027. They know `parts: 1` but not `aside`, and they write both the record and the second
copy without it. They also keep `base` only when they drop nothing, so `aside` inside the record, or a mark `parts: 2`, would
cost them the common state, and an emptied text could come back. Only when the browser has no room for the key does `aside`
stay in the record. `app_save_check.js` runs the real app of such a copy, kept as `app_a32d6cc1.js.gz`. A new field that
these copies do not know needs the same care.

The key is written just before the record. Without a record it counts for nothing, but only Clear and the next save delete it:
another window may have written it a moment ago.

The key also lists the scores and attempts (`old`), as the second copy does: when none is left, the record was cleared and
nothing comes back. Same limit as for answers: when an older copy cleared a record without any score or attempt, a module set
aside comes back as set aside.

## Parts a copy does not know (MF-38, January 2, 2027)

`cleanProgress` no longer drops anything. What it does not accept (an unknown lesson, field or section, a value that is
damaged or over a limit) goes to `progress.more`, in the shape of the record itself (`leftOut`). No page reads it. Exports
and `progress.json` have it back in its place (`natural`). When a place has a value of its own by now, the text under `more`
goes to `kept` (`settle`). Progress & backup lists these parts and offers them as a file.

The copies up to January 1, 2027 drop what they do not know, and the one between Release 13 and that day also loses `base`
over it. So the main browser record holds only what those copies know. Everything else, `more` and the fields in
`LATE_FIELDS`, stands under `nma-progress-v4-late` as `{ by, places, old, r }`. `r` has the shape of the record. `old` tells a
Clear from a change, as for the second copy. Only when the browser has no room for the key does it all stand in the record.

A record whose `by` or `places` is newer than this copy is shown but not written (`newerThan`, `hold` in boot). The learner
can export it, or choose to change it here all the same. The folder save asks before it writes over a newer `progress.json`.
Cancel leaves it alone. Save here anyway joins both: unknown parts stay (`more`), and the
file as the newer copy wrote it stays as `progress.from-newer-copy-<date>.json`. A file of another version, or
with a higher `places`, is always refused: export here and import in the newer copy, which moves the texts. While `hold` is set, closing the page asks once something was changed. Copies from before January 2, 2027 do not look at the stamp.

## Records the app cannot read (MF-51)

Text under the main key that is damaged, has another version or is something else is copied to
`northstar-progress-unreadable-<time>` before anything is written, together with the other three keys. The same text is
copied once, and a copy is never replaced. If there is no room, nothing is written until the learner has downloaded the
text. The message comes back on every visit until the learner closes it or removes that record (`nma-unread-closed` in the
browser holds the names of the closed ones; no export has it). A record with a higher version is not overwritten either, until the learner says so.

## The course folder

- The first save after Clear asks whether the old `progress.json` comes back (MF-1504, key `nma-cleared`). Starting over
  keeps it as `progress.before-clear-<date>.json`.
- The pages in the hand-in folders carry a check in their first line (`pageSeal`). A page that the learner changed is never
  replaced: the app writes its own beside it, with `.from-app` in the name (MF-50). A page without the check counts as the
  app's own only when it is, letter for letter, what the app would have written for the state before, with the line of
  January 1, 2027 and earlier taken for the present one (`WORK_LINE_OLD`), Mission B's old
  hand-in line too (`HAND_IN_OLD`), and boxes without text left out, since an update can add one. When an update changes the layout of these pages in
  another way, the first save after it keeps pages that nobody changed. So keep the old wording beside the new one.
- Starting over after Clear leaves the pages of earlier work in the folders until the learner writes there again. The
  message says so.
- Every folder is tried, and the message names the ones that failed (MF-1508). A file that the app made for a write that
  then failed is removed again (MF-1507).

## Dates of backups (MF-52)

`nma-backup` in the browser holds `since` (the first save there without a backup), `export` and `folder`, each with `on`, `read`
(lessons read then) and `mark` (`workMark`: a hash of the record without settings and common state). It is no part of the
record: no export and no `progress.json` has it, Import leaves it alone, Clear removes it. The app knows only that a
download was started, not that the file was kept, and says so ("Last export started").

## Texts past a limit (MF-1502)

A text over a limit is not stored. It stays on the page in `ui.over`, also after a redraw, with a message beside it, and is
tried again when another text gets shorter. Closing the page asks first. It is lost only when the page is closed.
No Mission attempt starts and none is marked handed in while such a text stands on that Mission, because it would get into
the wrong attempt. Export and the folder save name the texts that are not in the file.

## Places

Hand-in boxes, tables, write-up steps and rubric lines are stored by number, and a lesson's work by the lesson's name.
`tools/build/app_places.js` compares them with `build/saved_places.json`, and test_app.py fails when one moves. Accepting a
change with `--write` adds the moves to that list, each with a number `n`. The build puts them into `course-v3.js`
(`places`), and the app takes the learner's work along (`movePlaces`): notes, boxes, tables, answers, cards, kept texts and the
common state. A text whose place is gone goes to `kept`. A renamed case takes its answers along (`--case`). Each stored text says with `places` how far it was moved, so nothing
moves twice. After a move the late key is written last, for the same reason. The numbers stay the storage format: older
copies read it, and a list of moves is enough to follow a change (the choice made for MF-48, steps 2 to 5).

Known limit: a copy up to January 1, 2027 that opens the record after a move shows the texts under its own old numbers, and
what is typed there stays under the wrong box. Read_Me_First.txt tells learners to put the old copy away.
