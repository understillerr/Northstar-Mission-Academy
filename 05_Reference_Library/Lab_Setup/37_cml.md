# Cisco Modeling Labs Free — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** No-cost limited edition; Cisco account required. Included Cisco images are licensed for CML use only.

[Official download/resource route](https://developer.cisco.com/docs/modeling-labs/cml-free/) · [Official instructions](https://developer.cisco.com/docs/modeling-labs/cml-free/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Register through Cisco’s CML Free route and download the installation/reference-platform files appropriate to your supported deployment.

2. Follow Cisco’s installation guide, checking CPU virtualization, RAM and nested-virtualization requirements.

3. Create a small lab with the supplied permitted images and configure a point-to-point or switched topology.

4. Record counted nodes and keep within the current Free limit. The current documentation lists five simultaneous counted nodes; check the linked page for changes.

5. Keep supplied Cisco images inside CML; they are not licensed by this download for use in another emulator.

## Verify before starting

The small topology starts within its node allowance and its intended interfaces communicate.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
