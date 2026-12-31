# Wazuh self-hosted: setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Self-hosted software is free; Wazuh Cloud is a separate hosted offering. Use a dedicated lab guest, not your everyday PC as the monitored endpoint.

**Use the newest Wazuh 4.14.x, not 5.0.** Wazuh 5.0, released on December 15, 2026, doesn't load custom rules written for 4.x and has no `local_rules.xml`, so the rules in Lessons 14.3, 14.7 and 14.8 and Missions 14 and 16 won't work there.

[Download: the 4.14 virtual machine page](https://documentation.wazuh.com/4.14/deployment-options/virtual-machine/virtual-machine.html) · [Official instructions](https://documentation.wazuh.com/4.14/quickstart.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use the official 4.14 quickstart to select a supported Linux guest and current CPU/RAM/storage requirements. The central server needs substantially more memory than a tiny Linux client.

2. Install the 4.14 central components inside the lab VM using the official instructions, or import the prebuilt 4.14 virtual machine as Lesson 14.3 does. Read downloaded installation scripts before executing them. Keep generated credentials private.

3. Open the dashboard from the permitted lab management network. Follow Deploy new agent for the platform of a second lab VM, using the actual manager IP.

4. Verify the agent is active and its clock agrees with the manager. Generate a harmless failed login or a change to a file you explicitly configured for integrity monitoring.

5. Find the event/alert, record timestamp, agent and rule information, and explain any difference between collected events and triggered alerts.

## Verify before starting

The dashboard shows an active lab agent and you can locate the controlled test event.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
