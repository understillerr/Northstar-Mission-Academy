# Proxmox VE — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free software; optional subscriptions cover enterprise repository/support access.

[Official download/resource route](https://www.proxmox.com/en/products/proxmox-virtual-environment/get-started) · [Official instructions](https://www.proxmox.com/en/products/proxmox-virtual-environment/get-started)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use this only as an advanced alternative on a spare machine or explicitly disposable nested lab VM.

2. Download the official ISO and review installation requirements. Its installer writes to the selected disk; do not use your primary Windows disk.

3. Install on the spare/disposable target, secure management access and create one isolated test VM.

4. Use the documented no-subscription route where appropriate; enterprise repository/support access is separate.

## Verify before starting

The management interface can start and stop your isolated test VM.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
