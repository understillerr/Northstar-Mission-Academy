# Nmap — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://nmap.org/download.html) · [Official instructions](https://nmap.org/download.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

Optional: the lessons install the `nmap` package inside WSL2 from Module 17. Install Nmap on Windows only if you want it there too. This follows the Nmap book's "Windows" installation page (read December 11, 2026).

- **Choose Components.** All components are ticked by default (Nmap, Npcap, Ncat, Nping, Zenmap, Ndiff, the performance registry changes and adding Nmap to PATH). Keep them.
- **Npcap.** If you already installed Npcap with Wireshark, Npcap's guide says its installer won't replace a newer Npcap, nor the same version unless the options change. If Npcap's own options screen appears, choose as the [Wireshark page](05_wireshark.md) says: only **Restrict Npcap driver's access to Administrators only** ticked.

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
