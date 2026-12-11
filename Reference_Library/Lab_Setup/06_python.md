# Python 3 — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://www.python.org/downloads/windows/) · [Official instructions](https://docs.python.org/3/using/windows.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

Optional: the lessons run `python3` inside WSL2, which Ubuntu includes. Install Python on Windows only if you want it there too. This follows Python's "Using Python on Windows" page (3.15 documentation, read December 11, 2026).

- **What you download.** Python.org's Windows download is now the **Python install manager**, the same app the Microsoft Store offers. The older full installer, with its "Add python.exe to PATH" box, is marked deprecated in that page.
- **The install screen.** Double-click the file and choose **Install**. There are no features to pick.
- **The first run.** Open a new terminal and run `python`. With no Python installed yet, the install manager downloads the latest stable release. If it asks to add a folder to your PATH, the page calls that optional: `py` and `python` work without it.

## Set it up

1. Install a supported Python 3 release from Python.org. Follow the current Windows installer/manager instructions.

2. Open a new terminal and run python --version. If Windows opens the Store or the command is unavailable, use the installer documentation to fix the runtime/path first.

3. Create a project directory and run python -m venv .venv. On Windows use .venv\Scripts\python.exe directly; on Linux use .venv/bin/python. No activation-policy changes are necessary.

4. Run the supplied course scripts with that interpreter. Keep separate environments for tools that need additional packages.

## Verify before starting

python --version reports Python 3, and your environment interpreter prints hello from a short test script.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
