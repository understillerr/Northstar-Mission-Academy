# Visual Studio Code — setup and verification

**Where it runs:** the editor on your Windows host; with its WSL extension, the files, Python and tests it works on stay in WSL2 Ubuntu

**Access and cost:** The editor is free; optional extensions and hosted AI services can have separate pricing. The course needs only Microsoft's free WSL and Python extensions.

**Where the course uses it:** [Python in depth: building a tested tool](../../Lessons/08_Scripting_automation_and_version_control/08-09_python-depth.md), Try it Part 5, opens the lesson's Python project from WSL2 in VS Code, runs its pytest suite in the Test Explorer and finds a planted bug with a breakpoint and Debug Test.

[Official download/resource route](https://code.visualstudio.com/download) · [Official instructions](https://code.visualstudio.com/download)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

Lesson 8.9 Part 5 uses it. This follows the VS Code docs page "Visual Studio Code on Windows" (read December 11, 2026).

- **Which download.** Take the **User setup**. The docs recommend it for most people: it needs no administrator rights and updates itself most smoothly.
- **PATH.** The docs say setup adds VS Code to your PATH. Keep that option, so `code` works in a terminal.
- **Copilot command.** Setup can also add GitHub Copilot's `copilot` command; that is a separate product with its own license and the course doesn't use it. Your choice.

## Set it up

1. Install the Windows editor with the choices above.

2. Install Microsoft's **WSL** extension (`ms-vscode-remote.remote-wsl`) from the Extensions view, or run `code --install-extension ms-vscode-remote.remote-wsl` in PowerShell.

3. In your WSL2 terminal, run `code --version`. It prints the version number, which means WSL can start the Windows editor. The first `code` command in WSL downloads VS Code's server into `~/.vscode-server`.

4. Follow Lesson 8.9 Part 5: it installs the Python extension into WSL with `code --install-extension ms-python.python`, writes the folder's `.vscode/settings.json` and opens the folder with `code .`.

5. When VS Code asks about Workspace Trust, trust only folders whose files you wrote or have checked. In Restricted Mode it won't run tasks, debug or apply the folder's settings, so open downloaded projects there first.

## Verify before starting

The window's bottom-left corner says `WSL: Ubuntu-24.04`, the Testing view lists the lesson's tests, and **Debug Test** stops at a breakpoint you set. Paid AI features are not required.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
