# OWASP Juice Shop — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://owasp.org/projects/juice-shop) · [Official instructions](https://pwning.owasp-juice.shop/companion-guide/latest/part1/running.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use a disposable VM and follow the official Running Juice Shop guide to choose a supported container or packaged deployment.

2. Publish the service only on guest localhost. Use a browser in that VM or a deliberate SSH tunnel for access.

3. Create a fictional user, explore normal shopping behavior and find the tutorial/scoreboard features.

4. Complete a beginner tutorial challenge and explain the missing control. Record only fictional account data.

5. Stop the lab service and keep its saved evidence outside the disposable VM.

## Verify before starting

The application and scoreboard load; a selected tutorial challenge records progress.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
