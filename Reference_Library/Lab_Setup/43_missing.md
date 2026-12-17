# MIT Missing Semester — setup and verification

**Where it runs:** in your WSL2 Ubuntu terminal (Git) and your browser.

**Access and cost:** Free lecture notes and videos, licensed CC BY-NC-SA; no account. The exercise clones a public GitHub repository, which needs no account either.

**Where the course uses it:** [Git fundamentals](../../Lessons/08_Scripting_automation_and_version_control/08-07_git.md), Try it Part 11 (optional) answers the 2026 lecture "Version Control and Git" exercises 2 and 5 on the class website's real history.

[Official download/resource route](https://missing.csail.mit.edu/2026/version-control/) · [Official instructions](https://missing.csail.mit.edu/)

Publisher pages and requirements can change. Review the current instructions before you start; record what you actually see, not an assumed version from a screenshot.

## What to pick when you sign up

Nothing to pick: read the lecture in your browser.

## Set it up

1. Read the lecture's Exercises (official route above).

2. In `~/m8lab`, run `git clone https://github.com/missing-semester/missing-semester`.

## Verify before starting

`git -C ~/m8lab/missing-semester log --oneline | wc -l` prints a number in the hundreds (867 on December 14, 2026).

## If the check does not pass

`fatal: unable to access` means no network to GitHub: read the course's run in Part 11 instead. Record the exact error. Never pay or start a trial to make a step work: every part that uses this site is optional.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. Delete the clone with `rm -rf ~/m8lab/missing-semester`. Remove the `git graph` alias with `git config --global --unset alias.graph` if you don't want it.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
