# Proxmox VE — setup and verification

**Where it runs:** lab VM/service environment; verify manually

**Access and cost:** Free software; optional subscriptions cover enterprise repository/support access.

[Official download/resource route](https://www.proxmox.com/en/products/proxmox-virtual-environment/get-started) · [Official instructions](https://www.proxmox.com/en/products/proxmox-virtual-environment/get-started)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## Set it up

1. Use this only as an advanced alternative on a spare machine or explicitly disposable nested lab VM.

2. Download the official ISO and review installation requirements. Its installer writes to the selected disk; do not use your primary Windows disk.

3. Install on the spare/disposable target, secure management access and create one isolated test VM.

4. Use the documented no-subscription route where appropriate; enterprise repository/support access is separate.

## Verify before starting

The management interface can start and stop your isolated test VM.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)


**Where it runs:** a VirtualBox VM on your PC. Proxmox VE is itself a hypervisor, installed from its own ISO; here it runs inside VirtualBox, and the course uses it only for Linux containers, which need no hardware virtualization inside the VM.

**Access and cost:** Free and open source (GNU AGPL v3), published by Proxmox Server Solutions. No account or subscription: the subscription only buys access to Proxmox's enterprise update repository and support. The ISO is about 1.8 GB; the VM takes 4 GB of memory, 2 CPUs and a 32 GB disk that grows to about 5 GB after the install. Put the ISO and the VM on a drive with at least 35 GB free; the course used `D:`.

**Where the course uses it:** [Backups, RTO and RPO](../../Lessons/13_Security_architecture_and_resilience/13-05_backups.md), Try it Part 8, makes a small container, takes a snapshot and a backup, rolls back an "incident", copies the backup off the host, destroys the container as an attacker with root would, watches a protected backup get deleted anyway, and restores from the off-host copy.

[Official download/resource route](https://www.proxmox.com/en/downloads/proxmox-virtual-environment/iso) · [Official instructions](https://pve.proxmox.com/pve-docs/chapter-pve-installation.html)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to download and pick in the installer

The course installed Proxmox VE 9.3 (ISO version 9.3-1, November 25, 2026) in VirtualBox 7.2 on Windows 11 in December 2026. Proxmox's minimum for evaluation is a 64-bit CPU, 1 GB of memory plus what the guests need, a disk and one network card; 2 GB for the system is its recommendation.

- **Which file.** On the ISO downloads page, take **Proxmox VE 9.3 ISO Installer** (or the newest), the x86 one, not the ARM64 one. For 9.3-1 the file was `proxmox-ve_9.3-1.iso`, 1,808,074,752 bytes.
- **Check it.** The page lists a SHA256SUM beside each ISO. In PowerShell, `Get-FileHash` with the file's path prints its SHA-256; the two must match. For 9.3-1 it was `cc4fc97b9ac3a5712ad5b665195753571923a18e11f5c2ebb113fdc29a50bd36`.
- **Boot menu.** Keep **Install Proxmox VE (Graphical)** and press **Enter**.
- **"No support for hardware-accelerated KVM virtualization detected."** Click **OK**. On the course's PC, which also runs WSL2, VirtualBox didn't give the VM hardware virtualization. The course doesn't need it: containers run without it. Full virtual machines inside Proxmox would.
- **License.** Read the EULA (the software is under the GNU AGPL v3) and click **I agree**.
- **Target Harddisk.** Keep `/dev/sda` and the default file system, ext4. The installer erases the disk it installs to: inside this VM that is only the VM's own empty disk.
- **Location and Time Zone.** Pick your country, time zone and keyboard, then **Next**.
- **Administration Password and Email.** Type a root password twice (at least 8 characters; Proxmox recommends 12 or more) and write it down. For the email, `admin@example.com` will do: it's a reserved example address, and the lab VM sends no mail.
- **Management Network.** Keep the address the installer proposes from VirtualBox's NAT: 10.0.2.15/24 with gateway 10.0.2.2. Set **Hostname (FQDN)** to `pve13.lab.internal`.
- **Summary.** Click **Install**. It copies for several minutes and restarts on its own.

## Set it up

All `VBoxManage` commands run in an ordinary PowerShell window on your PC.

1. Download the ISO and check it as above. The commands below expect it at `D:\VirtualBox VMs\_iso\proxmox-ve_9.3-1.iso`; change the path if yours is elsewhere.
2. Create the VM. Card 1 is NAT, with two port forwards that only your own PC can use (127.0.0.1): 8006 for the web interface and 2222 for SSH. The disk is attached first, so once Proxmox is installed the VM starts from it and not from the ISO again:

```powershell
# Shortcut to VBoxManage for the commands below
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
# Create and register the VM in D:\VirtualBox VMs
& $vb createvm --name Proxmox-Lab --ostype Debian_64 --basefolder "D:\VirtualBox VMs" --register
# 2 CPUs, 4 GB of memory, VMSVGA graphics, BIOS firmware, NAT on card 1, no audio or USB, start from the disk first
& $vb modifyvm Proxmox-Lab --cpus 2 --memory 4096 --vram 32 --graphicscontroller vmsvga --firmware bios --nic1 nat --audio-driver none --usb-ohci off --boot1 disk --boot2 dvd --boot3 none --boot4 none
# Forward 127.0.0.1:8006 to the web interface and 127.0.0.1:2222 to SSH
& $vb modifyvm Proxmox-Lab --natpf1 "pve-web,tcp,127.0.0.1,8006,,8006" --natpf1 "pve-ssh,tcp,127.0.0.1,2222,,22"
# Make a 32 GB disk that grows as it fills
& $vb createmedium disk --filename "D:\VirtualBox VMs\Proxmox-Lab\Proxmox-Lab.vdi" --size 32768 --format VDI
# Add a SATA controller, attach the disk to port 0 and the ISO to port 1
& $vb storagectl Proxmox-Lab --name SATA --add sata --controller IntelAhci --portcount 2
& $vb storageattach Proxmox-Lab --storagectl SATA --port 0 --device 0 --type hdd --medium "D:\VirtualBox VMs\Proxmox-Lab\Proxmox-Lab.vdi"
& $vb storageattach Proxmox-Lab --storagectl SATA --port 1 --device 0 --type dvddrive --medium "D:\VirtualBox VMs\_iso\proxmox-ve_9.3-1.iso"
```

3. Start it (`& $vb startvm Proxmox-Lab`) and install as above. After the restart, the console shows a login prompt.
4. Take a snapshot of the fresh install, **with the VM shut down**. In the course's run, a snapshot taken while the VM was running stopped it in a broken state: it had to be powered off hard, and the change made just before was lost. Log in at the console (or over SSH, below) as `root`, run `shutdown -h now`, wait until VirtualBox shows the VM as powered off, then:

```powershell
# Snapshot the switched-off VM so you can return to a fresh install
& $vb snapshot Proxmox-Lab take installed-9.3
```

5. Leave the ISO attached or remove it once the VM is off; the VM starts from its disk either way.

The web interface is at `https://127.0.0.1:8006`. Your browser warns that it can't verify the certificate: Proxmox made its own at install (issuer `PVE Cluster Manager CA`), so no browser trusts it. Log in as `root` with the PAM realm and the root password, as Proxmox's guide says. Lesson 13.5 Part 8 works entirely in the shell, so the web interface is optional.

## Verify before starting

With the VM running, in PowerShell:

```powershell
# Open a shell on the Proxmox VM; type yes the first time, then the root password
ssh -p 2222 root@127.0.0.1
```

At the `root@pve13:~#` prompt, run `pveversion` and `pvesm status`. The course's run printed `pve-manager/9.3.1/4cbab754a7da645d (running kernel: 7.0.14-30-pve)` and two active storages: `local` (dir) and `local-lvm` (lvmthin). Type `exit` to leave.

## If the check does not pass

- **`ssh` times out or the connection is refused:** the VM isn't running yet, or the port forwards are missing: `& $vb showvminfo Proxmox-Lab --machinereadable | Select-String Forwarding` lists them. Wait a minute after the login prompt appears and try again.
- **`Permission denied (publickey,password)`:** the password is wrong. If it keeps failing, log in at the VM's console instead.
- **The installer stops, or the screen stays black:** Proxmox's guide suggests the **Terminal UI** entry on the boot menu when the graphical installer has driver problems.
- **The VM hangs, or stays "stopping":** power it off from VirtualBox and start it again; Proxmox recovers its file system journal on the next start. Then take snapshots only with the VM switched off.

Record the exact error and version. Do not disable machine-wide security settings to force a lab to work.

## Save and stop

In the Proxmox shell, run `shutdown -h now`, or use **Shutdown** on the node in the web interface. Don't take VirtualBox snapshots of the running VM. Record your outcome in the mission's My workspace tab and attach exported evidence there, such as the checksums Lesson 13.5 Part 8 prints. Delete the VM and its disk from VirtualBox (**Remove**, **Delete all files**) when you no longer need it; the backup copy in `northstar-lab\m13-proxmox` is about 4 MB.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
