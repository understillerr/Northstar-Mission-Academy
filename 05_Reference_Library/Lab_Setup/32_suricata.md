# Suricata — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://suricata.io/) · [Official instructions](https://suricata.io/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Install Suricata in a Linux lab VM using the project documentation. Download rules only from their legitimate distribution route.

2. Start with offline analysis of a packet capture you generated from harmless lab traffic. This avoids needing a correctly mirrored sensor interface.

3. Validate configuration, then use the documented offline PCAP mode to process that capture into a new output directory.

4. Read eve.json and distinguish traffic records from actual alerts. No alert can be a valid result for harmless traffic.

## Verify before starting

The capture is processed and the output records can be correlated with its timestamps/protocols.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
