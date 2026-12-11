# Visual Studio Code — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** The editor is free; optional extensions and hosted AI services can have separate pricing.

[Official download/resource route](https://code.visualstudio.com/download) · [Official instructions](https://code.visualstudio.com/download)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

Optional: no lesson requires an editor on Windows. This follows the VS Code docs page "Visual Studio Code on Windows" (read December 11, 2026).

- **Which download.** Take the **User setup**. The docs recommend it for most people: it needs no administrator rights and updates itself most smoothly.
- **PATH.** The docs say setup adds VS Code to your PATH. Keep that option, so `code` works in a terminal.
- **Copilot command.** Setup can also add GitHub Copilot's `copilot` command; that is a separate product with its own license and the course doesn't use it. Your choice.

## Set it up

1. Install the official Windows editor and open only the lab project directory.

2. Review Workspace Trust when opening downloaded projects. Install only necessary official language extensions.

3. Use the integrated terminal to run the interpreter/version checks for your chosen language.

4. Set a breakpoint in a small Python or Java lab and inspect a variable; Git changes should appear in Source Control.

## Verify before starting

You can edit, run and debug a harmless local script. Paid AI features are not required.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
