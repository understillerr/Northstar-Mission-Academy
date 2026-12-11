# OPNsense — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://opnsense.org/) · [Official instructions](https://docs.opnsense.org/manual/install.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Download the installer image for your VM architecture from OPNsense. Create a dedicated VM using the official hardware guidance.

2. Attach two isolated virtual networks named Northstar-Users and Northstar-Servers. Do not bridge either adapter to your physical LAN.

3. Install onto the VM disk and map the two adapters by their MAC addresses in the console. Set Users to 10.77.10.1/24 and Servers to 10.77.20.1/24.

4. Give the user/client VM 10.77.10.10/24 with gateway 10.77.10.1 and the server VM 10.77.20.20/24 with gateway 10.77.20.1. Do not add an internet-connected third adapter for the exercise.

5. Reach the web console from the appropriate lab network, change default credentials and create narrowly scoped interface rules. Export configuration securely; it can contain secrets.

## Verify before starting

The permitted client-to-server service works while a deliberately prohibited service fails; firewall logs explain the decisions.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
