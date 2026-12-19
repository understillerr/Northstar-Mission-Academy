# Beginner pilot kit (Phase 0)

Material for a pilot of Modules 0 to 3 with two or three people new to IT
security. The goal is real lesson times and real sticking points: the lessons'
own estimates have never been checked against a beginner.

Nothing here ships to learners: build.py doesn't read this folder.

## What testers get

Send each tester these three files and a ZIP of the latest release folder:

| File | What it is |
|---|---|
| `Tester_Guide.txt` | One-page guide: what to do, how to time, when you're stuck, what to send back, privacy. |
| `Time_Log.xlsx` | One row per lesson, Mission and module test in Modules 0 to 3 (36 rows), with stated minutes filled in. Testers enter minutes in four columns (reading, Try it, checks, setup); the total, the actual-to-stated ratio and a per-module Summary sheet calculate themselves. Opens in Excel, LibreOffice Calc and Google Sheets. |
| `Feedback_Form.txt` | A short "before you start" part, the same ten questions after each module (stuck points, skipped, copied without understanding, unexplained words, setup, fairness, app, keep going), and a final part. |

Give each tester a code (T1, T2, T3) and ask them to use it instead of a name.

## What comes back

After each module: the time log and that module's part of the form. At the end:
both files complete and an exported progress file from the app.

Keep returned files outside the course folder. They are private and never go
in the repository.

## Turning the returns into findings

```
python3 pilot_summary.py PATH_TO_RETURNED_LOGS > findings.md
```

One row per item: stated minutes, median actual minutes, ratio, how many
testers timed and finished it, stuck counts, "copied without understanding"
counts, median difficulty and median setup time; then every note by item.
Totals are recomputed from the minute columns, so any spreadsheet program's
save works. The feedback forms are read by hand alongside it.

## Rebuilding the time log

`make_time_log.py` reads titles and stated minutes from `_authoring/lessons`,
so rerun it if a Module 0 to 3 lesson's estimate or title changes (needs
openpyxl):

```
python3 make_time_log.py
```

## Done when

At least two testers finish Module 3 and their logs and forms are in.
