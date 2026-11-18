# Volatility 3 — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://volatility3.readthedocs.io/en/stable/) · [Official instructions](https://volatility3.readthedocs.io/en/stable/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Install Volatility 3 into a dedicated Python environment in an analysis VM using its official installation instructions.

2. Obtain a documented training memory image with permission and known provenance; record its checksum.

3. Use the framework help to choose plugins for the image operating system. For a Windows image, first identify it with windows.info.

4. Run a process-list plugin such as windows.pslist, record required symbol downloads and compare with the training image’s known scenario.

5. Keep the image read-only and export only the result tables needed for your case.

## Verify before starting

The image is recognized and a process table is produced; explain that memory analysis does not execute the captured processes.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
