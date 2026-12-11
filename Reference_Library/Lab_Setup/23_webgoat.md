# OWASP WebGoat — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://owasp.org/projects/webgoat) · [Official instructions](https://github.com/WebGoat/WebGoat)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use a disposable Linux VM with a container runtime and a browser in the same VM, or an explicitly configured local tunnel.

2. Follow the official project README to obtain the current image/release. Preserve its localhost-only port mappings for WebGoat and WebWolf.

3. Start the lab, open the documented localhost WebGoat URL and create a fictional training account.

4. Complete an introductory lesson, then a selected access-control lesson. Read the Java-oriented explanation and describe the corresponding defensive change.

5. Stop the container after use. Never publish this intentionally vulnerable service to your LAN or cloud.

## Verify before starting

The WebGoat page loads and a selected lesson records completion.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
