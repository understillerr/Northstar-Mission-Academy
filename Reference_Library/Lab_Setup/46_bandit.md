# OverTheWire Bandit — setup and verification

**Where it runs:** on OverTheWire's server, reached with `ssh` from your WSL2 Ubuntu terminal.

**Access and cost:** Free, no account: the Bandit pages (read December 14, 2026) name no cost or sign-up. You are a guest on someone else's server: stay inside the game.

**Where the course uses it:** [The shell and the filesystem](../../Lessons/03_Linux_fundamentals/03-01_linux-shell.md), Try it Part 10 (optional) plays levels 0 to 5.

[Official download/resource route](https://overthewire.org/wargames/bandit/) · [Official instructions](https://overthewire.org/wargames/bandit/)

Publisher pages and requirements can change. Review the current instructions before you start; record what you actually see, not an assumed version from a screenshot.

## What to pick when you sign up

Nothing to pick.

## Set it up

1. Read the Level 0 page.

2. Run `ssh -p 2220 bandit0@bandit.labs.overthewire.org`; the password is `bandit0`, as the Level 0 page says.

## Verify before starting

You see the Bandit welcome text and a prompt as `bandit0`.

## If the check does not pass

`Connection refused` or a timeout means the port is missing or your network blocks outgoing SSH. Don't publish level passwords anywhere. Record the exact error. Never pay or start a trial to make a step work: every part that uses this site is optional.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. Type `exit` to leave each level.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
