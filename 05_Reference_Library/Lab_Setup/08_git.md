# Git — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://git-scm.com/downloads) · [Official instructions](https://git-scm.com/downloads)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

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
