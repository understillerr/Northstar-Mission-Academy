# Ghidra — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://github.com/NationalSecurityAgency/ghidra/releases) · [Official instructions](https://github.com/NationalSecurityAgency/ghidra/releases)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use a dedicated analysis VM. Download Ghidra from the NSA project releases and install the JDK version required by that release’s installation guide.

2. Extract the archive and run its documented launcher. Portable installations may not appear in the PC check.

3. Create a non-shared project and import a harmless binary that you compiled yourself, not an unknown executable.

4. Run auto-analysis, search for a known string and compare decompiled output to your source. Do not execute a suspicious sample.

5. Export screenshots/notes; explain that decompiled output is an approximation.

## Verify before starting

Your known string and a corresponding function are visible in the analysis view.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
