# Git — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://git-scm.com/downloads) · [Official instructions](https://git-scm.com/downloads)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

Optional: the lessons run `git` inside WSL2 from Lesson 8.7. Install Git for Windows only if you want Git on Windows too. The screen names below come from the Git for Windows installer's own script (`installer/install.iss` in the git-for-windows/build-extra repository, read December 11, 2026).

- **Select Components.** Keep what is ticked. Adding a desktop icon is your choice.
- **Choosing the default editor used by Git.** Pick **Notepad** or **Visual Studio Code** (if you installed it). The installer itself warns that Vim, the default, is hard to use and is the default only for historical reasons.
- **Adjusting the name of the initial branch in new repositories.** Either choice works for the course.
- **Every later screen** (PATH, SSH executable, HTTPS backend, line endings, terminal emulator, `git pull` behavior, credential helper, extra options): keep the option already selected.
- **Configuring experimental options.** Leave them off.

## Set it up

1. Install Git for Windows from the official download route; on Ubuntu use the distribution package.

2. Open a new terminal, run git --version, and set a lab author name/email locally in a new repository if you will share it.

3. Inside a disposable lab project run git init, create README.md, git add README.md and git commit -m "Initial lab record".

4. Use git status and git diff before each commit. Exclude credentials, raw personal evidence and private VM exports.

## Verify before starting

git log --oneline shows your initial commit and git status explains any uncommitted changes.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
