# MISP — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://www.misp-project.org/download/) · [Official instructions](https://www.misp-project.org/download/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Choose the project’s documented evaluation VM/container deployment and check its current resource requirements before downloading.

2. Deploy only on a lab management network and change any evaluation credentials immediately.

3. Create a private lab event with a fictional indicator using example.com or documentation-only addresses; do not publish it.

4. Tag confidence, source, date and handling restrictions. Export the event as JSON and review its contents.

5. Do not connect external sharing communities or synchronize real intelligence during this introductory exercise.

## Verify before starting

A private event contains the fictional indicator and the exported JSON retains its context.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
