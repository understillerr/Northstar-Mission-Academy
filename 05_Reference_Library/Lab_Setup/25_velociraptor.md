# Velociraptor — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://docs.velociraptor.app/) · [Official instructions](https://docs.velociraptor.app/docs/deployment/quickstart/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Download the official binary for a disposable Windows or Linux lab endpoint. Start with the project’s local quickstart rather than an enterprise deployment.

2. Follow the quickstart to start the local GUI, then use its generated local URL/credentials. Do not expose the interface to the public network.

3. Collect a small, documented artifact from your own test endpoint, such as process information or a deliberately created lab file.

4. Inspect collection metadata, export results and record collection time and scope.

5. Stop the quickstart process and keep exported evidence before restoring the endpoint snapshot.

## Verify before starting

A collection completes and its output includes your controlled test artifact.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
