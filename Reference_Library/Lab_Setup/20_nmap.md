# Nmap — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://nmap.org/download.html) · [Official instructions](https://nmap.org/download.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Install Nmap from the official site. Review any bundled capture-driver terms if installing on Windows.

2. Write the exact lab target IP in your scope record. Do not use a subnet range for the first exercise.

3. Run nmap -sT -p 22,8000 TARGET with TARGET replaced by your one lab server IP. TCP connect scanning avoids requiring raw-packet privileges.

4. Start or stop the lab HTTP server and repeat the same scan. Explain open versus closed versus filtered without guessing beyond the evidence.

5. Save normal output with the -oN option and attach that text report.

## Verify before starting

Results change as expected when your known test service starts/stops; the target is your own lab VM.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
