# Ubuntu Desktop 24.04 LTS lab guest: setup and verification

**Where it runs:** inside VirtualBox, as the isolated lab guest Mission 1 builds.

**Access and cost:** Free; follow Ubuntu's license.

[Ubuntu 24.04 downloads](https://releases.ubuntu.com/24.04/) · [Official install tutorial](https://ubuntu.com/tutorials/install-ubuntu-desktop)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. From releases.ubuntu.com/24.04, Ubuntu's own download server, download the desktop image whose name ends in `desktop-amd64.iso` (about 6 GB). If the folder holds several, take the one with the highest number.

   **On an Apple silicon Mac, or Windows on ARM (not tried here):** that file won't start. Open Ubuntu's server for other processors, [cdimage.ubuntu.com/releases/24.04/release](https://cdimage.ubuntu.com/releases/24.04/release/), and take the file whose name ends in `desktop-arm64.iso` (about 4 GB), again the one with the highest number.

   Check the download either way. The same folder holds a file named `SHA256SUMS`. In the folder you downloaded to, run `Get-FileHash <file>` in PowerShell, or `shasum -a 256 <file>` in a Mac's Terminal. The long number must match the one next to your file's name in `SHA256SUMS`; capital and small letters don't matter. If it doesn't match, delete the file and download it again.

2. Install it into a new VirtualBox guest as Mission 1, task 3 describes. In Ubuntu's installer, "Erase disk and install Ubuntu" means the VM's empty virtual disk (the review page names it VBOX HARDDISK), not your computer's drive. Close any offer to upgrade to a newer release, so the guest stays on 24.04.

3. While the guest is still on NAT, open a terminal and run `sudo apt update && sudo apt upgrade`, then `sudo apt install curl`.

4. Isolate the guest and take its two snapshots, as the VirtualBox guide and Mission 1, tasks 4 to 7, describe.

## Verify before starting

`grep PRETTY_NAME /etc/os-release` names Ubuntu 24.04, you can sign in and run `sudo`, and on the isolated network `ip route` has no line starting with `default` and `ping -c 3 1.1.1.1` fails.

## If the check does not pass

Record the exact error and version. A `not found` message means a tool isn't installed, which proves nothing about the network: switch the guest back to NAT, install it, and isolate the guest again. Do not disable machine-wide security settings to force a lab to work. Use Mission 1's last section, which installs nothing, while you investigate.

## Save and stop

Record the outputs in your Mission 1 notes as evidence notes, with times and your time zone. Shut the guest down from Ubuntu's power menu.

[Safe lab setup guide](../Orientation/01_Safe_Lab_Setup.md)
