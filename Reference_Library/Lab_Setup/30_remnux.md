# REMnux — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://docs.remnux.org/) · [Official instructions](https://docs.remnux.org/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Download the official prebuilt REMnux appliance and verify its published checksum before importing it into your hypervisor.

2. Follow the project first-use/update instructions while the VM has temporary NAT access.

3. Disconnect internet adapters, disable shared folders/clipboard and take an analysis-baseline snapshot.

4. Start with a harmless file: compute its hash, identify its file type and extract printable strings.

5. Keep live malware execution outside the beginner course. Save your notes before resetting the VM.

## Verify before starting

The VM boots on its isolated network and static analysis of your harmless sample matches its known contents.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
