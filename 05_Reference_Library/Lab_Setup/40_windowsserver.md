# Windows Server evaluation — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Time-limited evaluation, currently 180 days; not a permanent free Windows license.

[Official download/resource route](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025) · [Official instructions](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Download the evaluation ISO through Microsoft’s registration route. Note the evaluation expiry before scheduling the lab.

2. Install only inside a new VM. Patch/activate using the official evaluation instructions, then isolate it on the lab network.

3. For directory labs use a fictional domain such as ad.northstar.test and lab-only accounts. Keep its DHCP/DNS separate from the home network.

4. Snapshot before adding roles. Do not attempt to bypass the evaluation expiry; use valid student licensing if available or the no-install course alternative.

## Verify before starting

The evaluation VM boots, its expiry is recorded, and the intended directory/DNS tests run within the lab.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
