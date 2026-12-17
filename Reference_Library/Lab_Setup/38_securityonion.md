# Security Onion — setup and verification

**Where it runs:** a VirtualBox VM on your PC, on VirtualBox's host-only network (192.168.56.0/24), so only your PC can reach it. You use it from Chrome or Edge on Windows. The course installs the Import type, which analyzes capture files you upload and doesn't watch live traffic.

**Access and cost:** Free, with no account or subscription. Security Onion is under the Elastic License 2.0, which Setup asks you to accept by typing AGREE; the third-party tools in it keep their own open-source licenses. The installer ISO is 12.8 GB (12,835,618,816 bytes for 3.5.0). The Import type needs at least 2 CPU cores, 4 GB of RAM, a 100 GB disk and one network interface, which Security Onion calls the absolute bare minimum. The course's VM had 4 CPUs and 8 GB, and even then the console showed 70 to 88 % of the memory in use. Keep at least 150 GB free on the drive that holds the ISO and the VM; a second drive such as D: is a good place.

**Where the course uses it:** [Alert triage and the SOC workflow](../../Lessons/14_Logging_SIEM_and_security_operations/14-04_alert-triage.md), Try it Part 8, uploads a made-up capture, triages the five Suricata alerts it raises, follows the attack through Zeek's web and DNS logs in Hunt and reads the packets, and finds that the only high alert was a false positive.

[Official download/resource route](https://github.com/Security-Onion-Solutions/securityonion/blob/3/main/DOWNLOAD_AND_VERIFY_ISO.md) · [Official instructions](https://docs.securityonion.net/en/3/main/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

The course ran Security Onion 3.5.0 (ISO `securityonion-3.5.0-20261208.iso`) in VirtualBox 7.2.10 on Windows 11 in December 2026.

- **VirtualBox, New VM:** select the ISO and tick **Skip Unattended Installation**; VirtualBox sets the type to Linux, Oracle Linux 9.x (64-bit). Give it 4 CPUs (2 at the least), 8192 MB of memory (4096 at the least) and a new 100 GB disk, dynamically allocated so it only uses what it fills.
- **VM settings, before the first start:** under Display, set the graphics controller to **VBoxSVGA**; with the default VMSVGA the screen stayed black on the author's PC. Under Network, attach Adapter 1 to **Host-only Adapter** (the VirtualBox Host-Only Ethernet Adapter, 192.168.56.1 on your PC). Audio and USB can be off.
- **Boot menu:** **Install Security Onion 3.5.0**. The installer asks you to confirm that it may wipe the VM's disk, then for an administrator user name and a password, twice. It took about 25 minutes, then the VM restarted.
- **Setup:** it starts by itself when you sign in at the VM's console with that user. Pick **Install**, then **IMPORT**, and answer yes to **Airgap**: the ISO holds everything, and the VM has no internet on the host-only network. Then: a hostname (the course used `so-import`), the one network interface, a **STATIC** address `192.168.56.120/24` with gateway `192.168.56.1`, the default DNS and Docker settings, an email-style user name for the web console (the course used `analyst@lab.test`) and its password, access **by IP**, and web access allowed from `192.168.56.1`, your PC's host-only address. Read the summary screen before you accept it.

## Set it up

1. Download the ISO, its signature and the signing key from the links on the official download page. Before you use the ISO, check its SHA-256 against the page in Windows PowerShell (change the path to where you saved it):

**Windows PowerShell**

```powershell
# Print the ISO's SHA-256 to compare with the download page
Get-FileHash -Algorithm SHA256 "D:\Northstar-lab\securityonion\securityonion-3.5.0-20261208.iso"
```

To check the signature too, in WSL2 run the page's `gpg --import` and `gpg --verify` commands on the same files through `/mnt/d/...`. They should print "Good signature" and the key fingerprint the page shows; gpg's warning that the key isn't certified only means you haven't marked it as trusted yourself.

2. Make the VM as "What to pick in the installer" says, keeping its folder on the drive you chose, and start it.

3. Install, then sign in at the console to start Setup and make the choices listed above. Type passwords yourself and keep them in your password manager. Setup ran for about 70 minutes on the author's PC and ended with "IMPORT setup is now complete!" and the console's address. Setup runs inside a terminal multiplexer: if a click or key lands in the plain shell in the lower half of the screen, press **Ctrl+B**, then the **Up arrow**, to get back to Setup.

4. Shut the VM down (see Save and stop) and take a snapshot while it's off, so you can return to a clean install.

On the author's PC VirtualBox ran alongside WSL2 through Hyper-V, which is slower, and the console showed repeated kernel "soft lockup" messages during Setup; they did no harm.

## Verify before starting

Start the VM and wait. Open `https://192.168.56.120` in Chrome or Edge on Windows. The browser warns that the connection isn't private, because Setup made its own certificate: check that the address is exactly `https://192.168.56.120`, your VM on a network only your PC reaches, then choose **Advanced** and continue. Sign in with the web user from Setup. Open **Grid**: the `so-import` row shows Role Import, Version 3.5.0 and Status OK.

## If the check does not pass

A black VM screen means the graphics controller is still VMSVGA: set VBoxSVGA with the VM off. If the page doesn't load, the VM may still be starting (SOC answered about 3 minutes after power on), the adapter isn't host-only, or Setup allowed a different address than your PC's host-only one, 192.168.56.1. If Grid shows a fault with "System appears to be restarting", wait: on the author's PC it turned OK about 8 minutes after boot. If the sign-in is refused, use the email-style user name and password you set in Setup, not the console's administrator. Record the exact error and version. Don't put the VM on a bridged network or turn off Windows security settings to make it work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. To stop, sign in at the VM's console and run `sudo shutdown -h now`, then wait until VirtualBox shows it powered off; take snapshots only while it's off. The VM grows as it stores data (about 13 GB after install); deleting it in VirtualBox Manager with its files frees the space, and the ISO can go once you no longer need to reinstall.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
