# VMware Workstation Pro — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free for personal, educational and commercial use. Guest operating-system licenses are separate.

[Official download/resource route](https://knowledge.broadcom.com/external/article/368667/download-and-license-information-for-vmw.html) · [Official instructions](https://knowledge.broadcom.com/external/article/368667/download-and-license-information-for-vmw.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Register/sign in at the Broadcom download route above. Choose the current Windows Workstation Pro installer; no paid subscription is required for the free desktop hypervisor.

2. Install it using the vendor wizard, restart Windows if requested, and open Workstation. Choose this OR VirtualBox; you do not need both.

3. Create a new VM using the Ubuntu ISO. Allocate 2 virtual CPUs, 4 GB RAM and a 30 GB dynamically allocated virtual disk as a starting lab allocation. Leave enough RAM for Windows.

4. Use NAT only for downloading updates. For isolated exercises, disconnect NAT and use a named LAN Segment such as Northstar-Lab. Put only the intended lab VMs on it. Do not use bridged networking.

5. Power off the configured VM and take a snapshot named clean-baseline. Practice restoring it after saving evidence outside the guest.

## Verify before starting

The console boots Ubuntu. After disconnecting NAT, lab peers can communicate but the guest cannot reach the public internet. A snapshot is listed.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
