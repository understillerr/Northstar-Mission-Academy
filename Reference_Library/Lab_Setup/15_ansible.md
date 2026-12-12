# Ansible community — setup and verification

**Where it runs:** WSL2 Ubuntu 24.04 (or your Ubuntu lab guest), installed into a virtual environment in your home folder

**Access and cost:** Free. ansible-core is licensed GPL-3.0-or-later and needs Python 3.12 or later (PyPI, read December 12, 2026).

**Where the course uses it:** [Hardening Linux](../../Lessons/03_Linux_fundamentals/03-06_linux-hardening.md), Try it Part 8, installs ansible-core 2.21.7 and runs a hardening audit playbook against your own machine.

[Official download/resource route](https://pypi.org/project/ansible-core/2.21.7/) · [Official instructions](https://docs.ansible.com/projects/ansible/latest/getting_started/index.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. In WSL2, run `export LC_ALL=C.UTF-8` first: Ansible refuses to start unless the locale is UTF-8.

2. Make a virtual environment with `python3 -m venv ~/m3-ansible`. If it says ensurepip is not available, install the `python3-venv` package with `sudo apt install python3-venv` and run it again.

3. Install the pinned version with `~/m3-ansible/bin/pip install ansible-core==2.21.7`, then check `~/m3-ansible/bin/ansible --version` prints `ansible [core 2.21.7]`.

4. Follow Lesson 3.6 Part 8 to write `inventory.ini` (only `localhost`, local connection) and `audit.yml`, check the syntax, dry-run with `--check --diff`, then run it twice and compare the `changed=` counts.

5. To manage other lab machines later, add them to the inventory and reach them over SSH with a dedicated lab account; verify host keys rather than disabling host-key checks, and never store real private keys or passwords in the playbook folder.

## Verify before starting

The first real run reports `changed=1` and writes the evidence file; a second identical run reports `changed=0`.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
