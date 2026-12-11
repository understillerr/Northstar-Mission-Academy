# VirtualBox base package: setup and verification

**Where it runs:** your Windows, macOS or Linux computer (the host). Mission 1 installs it and builds the lab guest in it.

**Access and cost:** Free base package under the GPL version 3. This course never needs the optional Extension Pack, which has its own personal-use and educational license.

[Official download page](https://www.virtualbox.org/wiki/Downloads) · [Official User Guide](https://www.virtualbox.org/manual/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Download the base package for your host from virtualbox.org and install it. Record the version number. On an Apple silicon Mac, use the Apple Silicon build: Oracle's 7.2 release notes say x86_64 VMs won't run on an Arm64 host.

2. Create the Ubuntu Desktop 24.04 guest as Mission 1, task 3 describes: 4096 MB of memory, 1 CPU, the default 25 GB disk, and Proceed with Unattended Installation cleared.

3. Keep the guest on NAT while it installs updates and curl (Mission 1, task 4). Shut it down before you change its network adapter.

4. For the exercises, set the first adapter's Attached to field to Host-only Adapter (the course default; VirtualBox gives the guest an address) or Internal Network (the strictest; you set addresses yourself). Never use Bridged Adapter for anything vulnerable or anything that runs attack tools.

5. Take the snapshots `01-clean-updated` (after updating, still on NAT) and `02-isolated-before-exercise` (after isolating), then test a restore as Mission 1, task 8 shows.

## Verify before starting

In the guest, `ip route` has no line starting with `default`, and `ping -c 3 1.1.1.1` and `curl -I --max-time 10 https://example.com` fail. After any restore, read the adapter's Attached to field again: a snapshot restores the network setting it was taken with.

## If the check does not pass

Record the exact error and version. If VirtualBox won't start a guest at all, check that hardware virtualization is on (Lesson 1.7, Building a safe practice lab). A green turtle in the VM window's status bar means VirtualBox is running through the Windows hypervisor, which WSL2 switches on; guests still work, but can be slower. The default is to leave Windows' security settings on and give a slow guest one CPU. Don't switch security settings off just to make a lab work. If a guest is too slow to use or won't boot, [Hyper-V and VirtualBox on the same Windows PC](62_hyperv_virtualbox.md) explains what keeps the Windows hypervisor running, what switching it off costs, and how to switch both ways. Use Mission 1's last section, which installs nothing, while you investigate.

## Save and stop

Record what you saw in your Mission 1 notes as evidence notes, with times and your time zone. Shut the guest down from its own power menu before you close VirtualBox.

[Safe lab setup guide](../Orientation/01_Safe_Lab_Setup.md)
