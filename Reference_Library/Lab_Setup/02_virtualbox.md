# VirtualBox base package: setup and verification

**Where it runs:** your Windows, macOS or Linux computer (the host). Mission 1 installs it and builds the lab guest in it.

**Access and cost:** Free base package under the GPL version 3. This course never needs the optional Extension Pack, which has its own personal-use and educational license.

[Official download page](https://www.virtualbox.org/wiki/Downloads) · [Official User Guide](https://www.virtualbox.org/manual/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

VirtualBox is the course's only hypervisor: Missions 1 and 11, Lessons 17.5, 22.7 to 22.10, 26.8 and 26.9 and Module C give VirtualBox steps and `VBoxManage` commands, and no lesson is written for another hypervisor. Install VirtualBox, not VMware or Hyper-V Manager, and you don't need a second hypervisor. The choices below follow the VirtualBox manual's "Installing on Windows Hosts" section (read December 11, 2026, for VirtualBox 7.2).

- **The feature list (Custom Setup).** Keep **Networking**: it holds both the bridged and the host-only drivers, and Missions 1 and 11 use host-only networks. Turn **USB support** off: it adds drivers so guests can use your USB devices, and no lesson passes a USB device into a guest. Turn **Python support** off: it is for scripting VirtualBox from Python on Windows, which no lesson does, and it needs Python already installed on Windows. The application itself can't be turned off.
- **Install location.** Keep the default under `C:\Program Files\Oracle\VirtualBox`. The lessons' PowerShell blocks call `VBoxManage.exe` there, and the manual says a custom folder must meet extra permission rules.
- **Shortcuts and file types.** Your choice. Linking `.vbox`, `.ova` and similar files to VirtualBox is harmless.
- **Driver warnings.** If Windows warns about the drivers, click **Continue**: the manual says VirtualBox might not work correctly otherwise.
- **Extension Pack.** Don't install it. The course never needs it, and it has its own license.

## Set it up

1. Download the base package for your host from virtualbox.org and install it. Record the version number. On an Apple silicon Mac, use the Apple Silicon build: Oracle's 7.2 release notes say x86_64 VMs won't run on an Arm64 host.

2. Create the Ubuntu Desktop 24.04 guest as Mission 1, task 3 describes: 4096 MB of memory, 1 CPU, the default 25 GB disk, and Proceed with Unattended Installation cleared.

3. Keep the guest on NAT while it installs updates and curl (Mission 1, task 4). Shut it down before you change its network adapter.

4. For the exercises, set the first adapter's Attached to field to Host-only Adapter (the course default; VirtualBox gives the guest an address) or Internal Network (the strictest; you set addresses yourself). Never use Bridged Adapter for anything vulnerable or anything that runs attack tools.

5. Take the snapshots `01-clean-updated` (after updating, still on NAT) and `02-isolated-before-exercise` (after isolating), then test a restore as Mission 1, task 8 shows.

## Verify before starting

In the guest, `ip route` has no line starting with `default`, and `ping -c 3 1.1.1.1` and `curl -I --max-time 10 https://example.com` fail. After any restore, read the adapter's Attached to field again: a snapshot restores the network setting it was taken with.

## If the check does not pass

Record the exact error and version. If VirtualBox won't start a guest at all, check that hardware virtualization is on (Lesson 1.7, Building a safe practice lab). A green turtle in the VM window's status bar means VirtualBox is running through the Windows hypervisor, which WSL2 switches on; guests still work, but can be slower. The default is to leave Windows' security settings on and to try one CPU for a guest that hangs at boot, unless its own page asks for more. Don't switch security settings off just to make a lab work. If a guest is too slow to use or won't boot, [Hyper-V and VirtualBox on the same Windows PC](62_hyperv_virtualbox.md) explains what keeps the Windows hypervisor running, what switching it off costs, and how to switch both ways. Use Mission 1's last section, which installs nothing, while you investigate.

## Save and stop

Record what you saw in your Mission 1 notes as evidence notes, with times and your time zone. Shut the guest down from its own power menu before you close VirtualBox.

[Safe lab setup guide](../Orientation/01_Safe_Lab_Setup.md)
