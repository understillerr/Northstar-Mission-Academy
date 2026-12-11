# Zeek — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://zeek.org/) · [Official instructions](https://zeek.org/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Install Zeek on a supported Linux lab VM using the official documentation, or start with the linked browser playground.

2. Use a small lab-generated PCAP. Run zeek -r capture.pcap in a new output directory containing no other case output.

3. Inspect conn.log and any protocol-specific logs. Compare their fields with the source packets.

4. Preserve the original capture and export a short explanation of one connection.

## Verify before starting

A connection record corresponds to traffic visible in the original capture.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
