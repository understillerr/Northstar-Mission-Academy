# Sysinternals / Sysmon — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://learn.microsoft.com/en-us/sysinternals/) · [Official instructions](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Download Process Explorer, Process Monitor and Sysmon from Microsoft. Use a Windows LAB VM for logging/service installation; tools installed there cannot be detected from your host.

2. Start Process Explorer and inspect a harmless application you opened. Use Process Monitor filters to restrict events to that application.

3. For Sysmon, read its official configuration/install documentation. On the lab VM only, review the EULA and configuration, then install using the documented administrative command.

4. Open Event Viewer > Applications and Services Logs > Microsoft > Windows > Sysmon > Operational. Start a harmless process and find the corresponding event.

5. Export selected lab events, record your filter/configuration and restore the snapshot when finished.

## Verify before starting

A controlled process event is visible. A registered service alone does not prove logging is configured correctly.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
