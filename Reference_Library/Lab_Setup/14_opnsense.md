# OPNsense — setup and verification

**Where it runs:** two VirtualBox VMs on your PC: OPNsense, the firewall, and srv01, a small Alpine Linux server. The lab adds your Kali VM as the client.

**Access and cost:** Free. OPNsense and Alpine Linux need no account. OPNsense takes 4 GB of memory and a 40 GB disk, srv01 512 MB and no disk, and Kali, as the course set it up, 8 GB, so the lab needs about 12.5 GB of memory free.

**Where the course uses it:** [Firewalls](../../Lessons/06_Network_defenses/06-01_firewalls.md), Try it Part 8, blocks srv01's database port on OPNsense for the users network, proves the web page still loads and reads the block in OPNsense's live log.

[Official download/resource route](https://opnsense.org/) · [Official instructions](https://docs.opnsense.org/manual/install.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## The lab network

Two VirtualBox internal networks, which reach nothing outside your PC:

- `northstar-users`: OPNsense's card 1 (LAN, 192.168.1.1/24, OPNsense's default) and, during the lab, Kali, which gets an address from OPNsense.
- `northstar-servers`: OPNsense's card 2 (Servers, 10.77.20.1/24, set in the lesson) and srv01 at 10.77.20.20.

Keep LAN at its default 192.168.1.1. Changing it from the web page cuts off the page you're using to change it.

## What to pick in the installer

Lesson 6.1 Part 8 uses it. The course ran it with OPNsense 26.7 and Alpine Linux 3.25.0 in VirtualBox 7.2 in December 2026.

- **Image.** OPNsense's download page offers several image types: take the **dvd** image for **amd64**. It arrives compressed as a `.bz2` file. Check the download's SHA-256 against the checksums file published beside it, then unpack it in your WSL2 Ubuntu terminal with `bzip2 -dk`, which keeps the original.
- **Logins.** The live system on the image starts with LAN on 192.168.1.1/24. Log in as `installer` (password `opnsense`) to start the installer.
- **Keymap.** Keep the default.
- **Install.** Pick **Install (ZFS)**, then **stripe**. On the disk list, press **Space** to tick the VM's disk (easy to miss), then confirm **Last Chance** with **YES**.
- **Root password.** Set one and write it down: it logs you in to the console and the web page.
- **Finish.** Choose **Complete Install** and let it reboot.

## Set it up

1. Create the OPNsense VM in VirtualBox: type **BSD**, version **FreeBSD (64-bit)**, 2 CPUs, 4096 MB of memory, **EFI** turned on, a new 40 GB disk, and the unpacked `.iso` in the optical drive. Under **Display**, set **Graphics Controller** to **VMSVGA**. Under **Network**, set **Adapter 1** to **Internal Network** named `northstar-users` and **Adapter 2** to **Internal Network** named `northstar-servers`. Turn audio and USB off.
2. Start it and install as above. When the installer reboots, let the VM come up from its disk. Remove the `.iso` from the drive only once the VM is switched off: removing it while the live system still runs from it stops OPNsense with endless `pager read error` lines. If that happens, power the VM off, remove the image and start it again.
3. At the console after the first start from disk, the banner shows `LAN (em0)` with 192.168.1.1/24. To shut OPNsense down, use the console menu or the VM's power button: it stops its services and prints `All buffers synced`, but the VM may stay on. Power it off after that line. Take a snapshot now, so you can return to a fresh install.
4. Download `alpine-virt-3.25.0-x86_64.iso` (or the current version), Alpine's small image for virtual machines, from Alpine's download server under `alpine/v3.25/releases/x86_64/`, and check its SHA-256 against the `.sha256` file beside it. In PowerShell, `Get-FileHash` prints a file's SHA-256.
5. Create srv01: type **Linux**, version **Other Linux (64-bit)**, 1 CPU, 512 MB of memory, **no disk**, the Alpine `.iso` in the optical drive, and **Adapter 1** on **Internal Network** named `northstar-servers`. It runs from the image every time, so nothing you type survives a shutdown; Lesson 6.1 Part 8 gives the lines to type after each start.
6. Follow Lesson 6.1 Try it Part 8. It moves Kali's card 1 to `northstar-users` for the lab and puts it back afterwards.

## Verify before starting

Start OPNsense, then Kali with its card 1 on `northstar-users`. Kali gets a 192.168.1.x address, and `https://192.168.1.1` in Kali's Firefox shows the OPNsense login page.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
