# PowerShell — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://learn.microsoft.com/en-us/powershell/scripting/install/installing-powershell-on-windows) · [Official instructions](https://learn.microsoft.com/en-us/powershell/scripting/install/installing-powershell-on-windows)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

Optional: the lessons use Windows PowerShell, which is already part of Windows. Install PowerShell 7 only if you want it. Microsoft's "Install PowerShell on Windows" page (read December 11, 2026) lists one MSI option for each choice below; the installer's screen offers the same choices.

- **Adding PowerShell to the PATH:** keep it on, so `pwsh` works in any terminal.
- **Registering the Windows Event Logging manifest:** keep it on, so Windows can record PowerShell 7's events.
- **Enabling PowerShell remoting:** leave it off. It lets other computers run commands on this PC, and no lesson needs that on your own PC.
- **The Open PowerShell and Run with PowerShell items in Explorer's right-click menu:** your choice.
- **Updating through Microsoft Update:** keep both update options on, so PowerShell 7 gets its security fixes through Windows Update.
- **Disabling telemetry:** your choice.

## Set it up

1. Windows includes Windows PowerShell. PowerShell 7 is an optional current cross-platform installation from Microsoft.

2. Open the chosen shell and run $PSVersionTable. Record the edition/version so your evidence is reproducible.

3. Practice Get-Process, Get-Service and ConvertTo-Json using non-sensitive test data. Read any course script before running it.

4. If an execution policy blocks a script, use the interactive commands or follow your administrator policy. Do not disable machine-wide security settings for the course.

## Verify before starting

$PSVersionTable returns a version and a sample object can be converted to JSON.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
