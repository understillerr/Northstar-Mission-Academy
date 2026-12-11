# Autopsy — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://www.autopsy.com/download/) · [Official instructions](https://www.autopsy.com/download/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

No lesson needs this tool, so the course hasn't checked its installer screen by screen. If you install it anyway, follow the official instructions linked above, and don't let it change Npcap or another capture driver you already installed for Wireshark.

## Set it up

1. Install Autopsy for Windows and create a new case in a lab-only folder.

2. Use a small supplied text/file set or a documented forensic training image; do not acquire your personal computer disk for this exercise.

3. Add the chosen data source, record its hash where applicable and select only the ingest modules needed for the exercise.

4. Search for the known fictional marker NORTHSTAR-TRAINING and record its path, context and timestamps.

5. Export a report and retain your case notes separately from the source evidence.

## Verify before starting

The known marker is found and you can distinguish source evidence from analyst interpretation.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
