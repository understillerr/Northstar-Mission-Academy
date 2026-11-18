# Security Onion — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** A free deployment route exists; commercial features/support and component licenses are separate.

[Official download/resource route](https://docs.securityonion.net/en/2.4/hardware.html) · [Official instructions](https://docs.securityonion.net/en/2.4/hardware.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Treat this as an advanced alternative, not an additional required SIEM. Read the current installation/license and hardware documentation.

2. Choose Import/Eval/Standalone based on your goal. Standalone currently lists at least 24 GB RAM and 200 GB storage for the node itself.

3. Use a dedicated lab VM/host with the appropriate network interfaces. Never install over your everyday Windows system.

4. Begin with an imported lab PCAP and inspect its resulting observations before attempting live sensor deployment.

## Verify before starting

A lab capture is imported and the resulting investigation can be explained.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
