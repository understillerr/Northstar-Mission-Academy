# Metasploitable 2: the lab's vulnerable target

**Where it runs:** a VirtualBox guest on an internal network that only your Kali VM shares. Never on a NAT, bridged or host-only adapter.

**Read this first:** Metasploitable 2 is vulnerable on purpose. Rapid7's exploitability guide lists backdoored services, a root shell listener and weak passwords, and its own login screen says never to expose it to an untrusted network. Anything that can reach it can take it over, so here it shares a network with Kali and nothing else: not your PC, not the domain lab VMs, not the internet. It is a 2012 Ubuntu build, a practice target and not a picture of a modern system.

[Rapid7: Metasploitable 2](https://docs.rapid7.com/metasploit/metasploitable-2/) · [Rapid7: exploitability guide](https://docs.rapid7.com/metasploit/metasploitable-2-exploitability-guide/) · [Kali: starting Metasploit](https://www.kali.org/docs/tools/starting-metasploit-framework-in-kali/) · [Metasploit: database support](https://docs.metasploit.com/docs/using-metasploit/intermediate/metasploit-database-support.html) · [VirtualBox: networking modes](https://www.virtualbox.org/manual/topics/networkingdetails.html)

## Why an internal network

Rapid7's guide suggests VirtualBox's host-only network. This course is stricter. The VirtualBox manual says host-only networking creates a software interface on the host, so your Windows PC sits on that network and can be reached from the target, and so can every other lab VM attached to it. An internal network carries traffic only between the VMs attached to it, hidden from the host and the outside world, and VirtualBox creates it by name when a VM first uses it. Nothing hands out addresses on it until you add a DHCP server for that one network, which step 4 does.

## What you need

- VirtualBox on your PC and the Kali lab VM (see the PC & lab setup view).
- About 2 GB of free disk for the unpacked disk image, plus 0.9 GB for the download.
- The image runs in 512 MB of memory with 1 virtual CPU, the values in its own `.vmx` file.

## Set it up

All `VBoxManage` commands run in an ordinary PowerShell window on your PC. Shut Kali down first.

1. Download `metasploitable-linux-2.0.0.zip` from Rapid7's Metasploitable page (the "Download now" button) into a folder of your own. Rapid7 publishes no checksum for it. The course's copy, fetched from Rapid7 and again from the SourceForge project, gave the same SHA-256 both times:

```powershell
# Hash your download; it should print 2AE8788E95273EEE87BD379A250D86EC52F286FA7FE84773A3A8F6524085A1FF
Get-FileHash -Algorithm SHA256 .\metasploitable-linux-2.0.0.zip
```

If the hash differs, stop and download it again. Don't boot an image you can't account for.

2. Create the VM and unpack the disk into its folder (change `D:\VirtualBox VMs` to your own VM folder):

```powershell
# Shortcut to VBoxManage for the commands below
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
# Register an empty 32-bit Ubuntu VM called NSLAB-MS2
& $vb createvm --name NSLAB-MS2 --ostype Ubuntu --basefolder "D:\VirtualBox VMs" --register
# Unpack Rapid7's zip next to it (it holds Metasploitable.vmdk)
Expand-Archive .\metasploitable-linux-2.0.0.zip -DestinationPath "D:\VirtualBox VMs\NSLAB-MS2"
```

3. Give it one network card on the internal network `nslab-target`, and switch off every way it could touch your PC:

```powershell
# 512 MB, 1 CPU, one card on nslab-target; no clipboard, drag and drop, remote display, sound or USB
& $vb modifyvm NSLAB-MS2 --memory 512 --cpus 1 --nic1 intnet --intnet1 nslab-target --nictype1 82540EM --macaddress1 000C29FADD2A --clipboard-mode disabled --drag-and-drop disabled --vrde off --audio-driver none --usb-ohci off --usb-ehci off --usb-xhci off
# Add the SCSI controller the image was built for and attach its disk
& $vb storagectl NSLAB-MS2 --name SCSI --add scsi --controller LsiLogic
& $vb storageattach NSLAB-MS2 --storagectl SCSI --port 0 --device 0 --type hdd --medium "D:\VirtualBox VMs\NSLAB-MS2\Metasploitable2-Linux\Metasploitable.vmdk"
```

The MAC address is the one the image's `.vmx` gives its first card. The 2012 Ubuntu inside remembers that address for `eth0`; with a new one it would name the card differently and never ask for an address.

4. Add a DHCP server that serves `nslab-target` and nothing else:

```powershell
# Hand out 10.66.6.100 to .120 on nslab-target only
& $vb dhcpserver add --network=nslab-target --server-ip=10.66.6.2 --netmask=255.255.255.0 --lower-ip=10.66.6.100 --upper-ip=10.66.6.120 --enable
```

5. Snapshot it before it ever boots. Every lab starts by restoring this snapshot:

```powershell
# The clean state: powered off, never booted
& $vb snapshot NSLAB-MS2 take ms2-clean
```

6. Put Kali on the same network, and unplug its other cables while the target is running, so Kali can't become a bridge to anything else (take a Kali snapshot first):

```powershell
# Kali's third card joins nslab-target; its NAT (1) and host-only (2) cables are unplugged
& $vb modifyvm "<your Kali VM name>" --nic3 intnet --intnet3 nslab-target --cable-connected1 off --cable-connected2 off
```

Plug a cable back in only while NSLAB-MS2 is powered off.

## Metasploit's database on Kali

Kali starts no network services at boot, the database included, so start it in each session. Run these in a Kali terminal:

```bash
# First time only: create the msf database, its user and the settings file
sudo msfdb init
# Every session: start PostgreSQL for Metasploit
sudo msfdb start
```

On the course's Kali (2026.1, Metasploit 6.4.135), two things went wrong after `msfdb init`:

- `msfdb init` wrote its settings file, `/usr/share/metasploit-framework/config/database.yml`, readable by root only, so `msfconsole` run as your user said `postgresql selected, no connection`. Metasploit's documentation says it loads stored connection details from the `~/.msf4` folder, so give your user its own copy, readable by you alone:

```bash
# Copy the database settings into your ~/.msf4, owned by you, mode 600
sudo install -m 600 -o "$USER" -g "$USER" /usr/share/metasploit-framework/config/database.yml ~/.msf4/database.yml
```

- `msfconsole` started from `/` stopped with `Permission denied - opendir @ /usr/lib/mysql/plugin/auth_pam_tool_dir`: its load-path cache walked into a folder MariaDB keeps private. Started from your home folder, it runs. Open a new terminal (it starts in your home folder) or `cd ~` first.

## Verify before starting

Start NSLAB-MS2, then Kali. The target shows a `metasploitable login:` prompt. In Kali:

```bash
# Your Kali address on nslab-target (10.66.6.100 to .120)
ip -br addr
# Find the target: hosts that answer on nslab-target
sudo nmap -sn -n 10.66.6.0/24
# Metasploit should print: Connected to msf. Connection type: postgresql.
cd ~ && msfconsole -q -x "db_status; exit"
```

The course's run found the DHCP server at 10.66.6.2, the target at 10.66.6.100 and Kali at 10.66.6.101, and `ping 1.1.1.1` on Kali failed with `Network is unreachable`. That failure is what you want.

## If the check does not pass

- **No address on Kali or the target:** check both cards say `nslab-target` exactly and the DHCP server is listed by `& $vb list dhcpservers`.
- **The target hangs at boot:** keep it at 1 CPU. On a PC where Windows runs its own hypervisor (WSL2 does), VirtualBox guests are slower and multi-CPU guests can fail; see [Hyper-V and VirtualBox on the same Windows PC](62_hyperv_virtualbox.md).
- **Never** fix a connection problem by moving the target to NAT, bridged or host-only.

## Save and stop

Shut Kali down normally. The target ignores the ACPI power button, so power it off and restore the clean snapshot:

```powershell
# Pull the plug on the target, then put it back to never-booted
& $vb controlvm NSLAB-MS2 poweroff
& $vb snapshot NSLAB-MS2 restore ms2-clean
```

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
