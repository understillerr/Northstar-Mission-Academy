# The progress record: every field and how two copies are joined

Read this before adding a field to what the app saves. The code is in `App/app.js`. A new field needs one line in each of
these places: `cleanX` (what is accepted), `copyProgress` (or the next click drops it), `fieldsOf` or the joining part of
`mergeCopies`, `topOrder`, and `partsText` with `readRecord` when Release 13 and older do not know it.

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
| `answers.<scope>.<question>` | `{ t }` a written answer or `{ v }` another one, `d: true` once submitted | see Answers below |
| `cards.<slug>.<term>` | `box`, `due`, `on`. Reserved for flashcards (MF-94): no page writes it yet | the later answer |
| `modules.<n>.aside` | module set aside with "I already know this module" (`on`: when, `off`: when it was undone) | the later mark counts |
| `settings`, `kept` | display (`theme`, `text`), track (`track`) and whether Module 0 is left out of it (`m0`: `out` or `in`), hours a week for the time estimates (`pace`: 1 to 60); texts kept from another copy | by place |
| `base` | the common state after the last folder save | stays in this browser |

## Answers

- `scope` is a lesson's slug, `module:<number>`, `checkpoint:<number>` or `case:<id>`. A case has no score: it counts as handed in when all its answers have `d`.
- `question` is the hash of the question's type, text and options. A changed question has no answer. A written answer to it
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

## Places

Hand-in boxes, tables, write-up steps and rubric lines are stored by number. `tools/build/app_places.js` compares them with
`build/saved_places.json`, and test_app.py fails when one moves. Storing them under fixed names is not done yet (MF-48,
steps 2 to 5).
