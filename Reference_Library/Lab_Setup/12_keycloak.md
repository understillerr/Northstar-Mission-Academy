# Keycloak — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://www.keycloak.org/) · [Official instructions](https://www.keycloak.org/getting-started/getting-started-docker)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use a disposable Linux VM with a container runtime. Follow the official quickstart, recording the image version. The linked Docker command can be used with a compatible Podman runtime after checking its options.

2. Publish Keycloak only to 127.0.0.1:8080 inside that lab environment. Open its console in the SAME environment; localhost on Windows is a different machine.

3. For a headless Ubuntu guest, use an SSH tunnel from the lab client to reach guest localhost, or use a desktop guest. Do not expose the admin console publicly.

4. Create a Northstar realm, separate from the master realm. Add trainee.alex and a helpdesk role. Assign the role to that user.

5. Use the account console to enroll a test second factor and test sign-in. Disable the test user and confirm new sign-in fails. Development mode is for this lab only.

## Verify before starting

An enabled test account signs in, a disabled account does not, and role assignment is documented without exposing tokens/passwords.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
