# Kali Linux: the lab's attack VM

**Where it runs:** a VirtualBox guest on your PC. Lesson 18.2's Greenbone section and the attack parts of Lessons 22.7 to 22.10 run on it; everything else in the course runs in WSL2 Ubuntu.

**Read this first:** Kali is a toolbox for attacking systems. Point it only at the course's lab target (Metasploitable 2 on the internal network `nslab-target`), never at a machine you don't own or haven't been told in writing that you may test. Kali's pre-built images all start with the same login, user `kali` and password `kali`, so change the password the first time you log in.

[Kali: Get Kali](https://www.kali.org/get-kali/) · [Kali: import the pre-made VirtualBox VM](https://www.kali.org/docs/virtualization/import-premade-virtualbox/) · [Kali: download images securely](https://www.kali.org/docs/introduction/download-images-securely/) · [7-Zip](https://www.7-zip.org/) · [VirtualBox: networking modes](https://www.virtualbox.org/manual/topics/networkingdetails.html)

## What you need

- VirtualBox on your PC (Mission 1 installs it).
- 7-Zip, to unpack the image. Kali's import guide names the official 7-Zip app for Windows.
- Memory: Lesson 18.2 says its Greenbone section needs a VM with about 8 GB of memory, and the course's own Kali ran with 8 GB and 2 CPUs. If your PC can't spare 8 GB next to Windows, skip the Greenbone section; this page gives no smaller tested size.
- Disk: check the download size on Kali's page, and leave room for the unpacked disk, which is larger, and for snapshots.

## Set it up

All `VBoxManage` commands run in an ordinary PowerShell window on your PC.

1. On Kali's Get Kali page, open **Pre-built Virtual Machines** and download the **VirtualBox** image: a `.7z` file named like `kali-linux-2026.3-virtualbox-amd64.7z` (2026.3 was the current release on December 11, 2026; the lessons ran on 2026.1 and 2026.2). Don't take the VMware, Hyper-V or QEMU image, and don't take an Installer image: the pre-built VirtualBox image is already installed and only needs importing. On an ARM computer (a Mac with an Apple chip, or Windows on ARM) this image won't start: Kali publishes it for Intel and AMD processors only. Kali also has an arm64 installer image, which the course didn't try. Metasploitable 2's image is made for Intel and AMD processors too, so Lessons 22.7 to 22.10 need such a computer.

2. Check the download before you unpack it. Kali publishes the list of hashes, `SHA256SUMS`, and its signature, `SHA256SUMS.gpg`, at `https://cdimage.kali.org/current/`, and that list includes the VirtualBox image. Check the signature, then your file, in WSL2 (change the Downloads path to yours):

```bash
cd /mnt/c/Users/<you>/Downloads
# Kali's signing key; the fingerprint must read 827C 8569 F251 8CC6 77FE  CA1A ED65 462E C8D5 E4C5
curl -fsSL https://archive.kali.org/archive-key.asc | gpg --import
gpg --fingerprint 827C8569F2518CC677FECA1AED65462EC8D5E4C5
# The hash list and its signature; the check must say "Good signature"
curl -fsSLO https://cdimage.kali.org/current/SHA256SUMS
curl -fsSLO https://cdimage.kali.org/current/SHA256SUMS.gpg
gpg --verify SHA256SUMS.gpg SHA256SUMS
# Your file against the signed list; it must print the file name and OK
sha256sum --check --ignore-missing SHA256SUMS
```

On December 11, 2026 the signature check printed `Good signature from "Kali Linux Archive Automatic Signing Key (2025) <devel@kali.org>"`, followed by a warning that the key is not certified with a trusted signature. Kali's guide shows the same warning: it means you haven't signed Kali's key yourself, which is why you compare the fingerprint. If `sha256sum` prints `FAILED`, download the image again and don't unpack it. If it prints `no file was verified`, Kali released a newer version after your download: fetch the two files from that release's own folder instead, for example `https://cdimage.kali.org/kali-2026.3/`.

3. Unpack the `.7z` with 7-Zip into your VM folder (for example `D:\VirtualBox VMs`). It makes a folder that holds a `.vbox` file and the VM's disk.

4. Add it to VirtualBox. Kali's guide uses the VirtualBox window (**Machine**, **Add**, then pick the `.vbox` file). From PowerShell it's one command:

```powershell
# Shortcut to VBoxManage for the commands below
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
# Register the unpacked VM (use the path of the .vbox file 7-Zip made)
& $vb registervm "D:\VirtualBox VMs\<folder 7-Zip made>\<name>.vbox"
# Its name is in this list; the commands below call it <your Kali VM name>
& $vb list vms
```

5. Before the first start, set its memory, CPUs and network cards. Card 1 is NAT, for updates. Card 2 is host-only, so the card numbers match the [Metasploitable 2 page](63_metasploitable.md), which later adds card 3 on `nslab-target` and unplugs cards 1 and 2 while the target runs:

```powershell
# 8 GB, 2 CPUs, card 1 NAT, card 2 host-only; no shared clipboard or drag and drop between Kali and your PC
& $vb modifyvm "<your Kali VM name>" --memory 8192 --cpus 2 --nic1 nat --nic2 hostonly --hostonlyadapter2 "VirtualBox Host-Only Ethernet Adapter" --clipboard-mode disabled --drag-and-drop disabled
```

If `modifyvm` says the host-only adapter doesn't exist, `& $vb list hostonlyifs` prints the name your PC uses.

6. Start it, log in as `kali` with password `kali`, open a terminal and change the password:

```bash
# Set your own password for the kali user
passwd
# Bring the packages up to date while card 1 (NAT) is connected
sudo apt update && sudo apt full-upgrade -y
```

7. Shut it down from its own menu, then take the clean snapshot the later pages restore to:

```powershell
# The clean state: updated, powered off
& $vb snapshot "<your Kali VM name>" take kali-clean
```

## Verify before starting

In a Kali terminal:

```bash
# The release: the line names Kali
grep PRETTY_NAME /etc/os-release
# Memory: the Mem line's total should be close to 8 GB
free -h
# Network cards: besides lo, two cards, both UP
ip -br addr
```

## If the check does not pass

- **The VM won't start or is very slow:** on a PC where Windows runs its own hypervisor (WSL2 does), VirtualBox guests are slower and multi-CPU guests can fail to boot. Try `--cpus 1` with the VM off, and see [Hyper-V and VirtualBox on the same Windows PC](62_hyperv_virtualbox.md).
- **Only one card in `ip -br addr`:** shut Kali down and run step 5's `modifyvm` again. VirtualBox only changes cards while the VM is off.
- **The signature or hash check failed:** don't import the image. Download it again from Kali's own page.

## Save and stop

Shut Kali down from its own menu (or `sudo poweroff`). Before an attack lab, set up the target and Kali's third card as the [Metasploitable 2 page](63_metasploitable.md) shows, and take a Kali snapshot first, as it says.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
