# Ansible community — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://docs.ansible.com/projects/ansible/latest/getting_started/index.html) · [Official instructions](https://docs.ansible.com/projects/ansible/latest/getting_started/index.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use a Linux lab control VM (not native Windows as the control node). Follow the community installation guide for a supported Python environment.

2. Create an inventory with only your lab VM IPs. Configure SSH using a dedicated lab account; verify host keys rather than disabling host-key checks.

3. Run ansible --version, then the documented ping module against the inventory. This checks Ansible connectivity, not an ICMP ping.

4. Write a playbook that creates a harmless file in /tmp or a lab-user directory. Run it twice and compare changed counts.

5. Do not store real SSH private keys or passwords in the repository. Restore lab state or remove only the test file when done.

## Verify before starting

The first run changes the intended file; a second identical run reports no unnecessary change.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
