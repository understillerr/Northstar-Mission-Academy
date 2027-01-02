# Windows 11 lab VM

**Where it runs:** a VirtualBox guest on your PC, called `Win11-Eval` in this course. The Windows work of Modules 0, 7, 14, 15, 17, 22, 26 and 27, of Elective C and of Missions 7 and 11 can run in it. For Module 7 your own Windows PC also works. For detonating a sample (Lessons 26.8 and 26.9) and for attack tests (Lesson 15.5 and Elective C) only an isolated VM will do.

**Access and cost:** free for 90 days, with no product key. Microsoft's evaluation is for testing. When the 90 days are over, the desktop background turns black, Windows says that the license has expired, and the PC shuts down every hour. Don't look for a way around that: build a new VM with this page, and keep your results outside the VM. The list of what goes back into it is under "When the 90 days are over" below.

[Microsoft: Windows 11 Enterprise evaluation](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise) · [Microsoft: Windows 11 requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements) · [VirtualBox: VBoxManage reference](https://www.virtualbox.org/manual/topics/vboxmanage.html)

## What you need

- VirtualBox 7.1 or newer on your PC (Mission 1 installs it). The course built this VM on January 1, 2027 with VirtualBox 7.2.10, beside WSL2.
- Memory: 4 GB for the VM, which is Windows 11's own minimum, on top of what your PC uses. With 8 GB in the PC, close everything else first.
- Disk: 50 GB free for the VM, plus 8 GB for Microsoft's ISO. The course's VM, with updates and all its snapshots, took 32 GB on the PC; every run adds to it until you restore a snapshot.
- Processors: 3 for the installation, then 1. Windows 11 setup refuses a VM with one. But on a PC where WSL2 is on, VirtualBox 7.2.10 has trouble with more than one: with 2 the VM stopped at a black screen before Windows started, and with 3 it froze twice in two and a half hours. With 1 it ran without a fault. One is fewer than Microsoft asks for, so this is only a way around that VirtualBox fault: if your VM runs well with 3, or your PC doesn't use WSL2, keep 3 and skip step 6.
- Time: about three hours, most of it waiting: half an hour for the installation and more than an hour for updates.

This page's VM is for Intel and AMD processors. On a Mac with an Apple chip, or Windows on ARM, this file won't start. Microsoft also offers the evaluation as an Arm64 ISO, and Oracle's 7.2 manual lists Windows 11 as a guest there, so another route may work; nobody has tried it here. [What may work on ARM](00_Shared_Setup.md#mac-or-windows-on-an-arm-processor) has the details. Every lesson that uses the VM has its outputs on the page.

## Set it up

The commands for your PC run in an ordinary PowerShell window. They use the short names `$vb` and `$folder` from step 2: in a new window, run those two lines again first.

1. On Microsoft's page, choose the **64-bit ISO** of **Windows 11 Enterprise**, in the language you want. Microsoft asks for a name and an email address before the download. Save it, for example, as `D:\ISO\win11-eval.iso`. The course's file, from September 2026, had 8,225,329,152 bytes.

   Check the file before you use it. In PowerShell on your PC, with your own path:

```powershell
# Work out the SHA-256 of the ISO; this can take a minute
Get-FileHash D:\ISO\win11-eval.iso -Algorithm SHA256
```

   Microsoft lists the right numbers in [How to verify the authenticity of a Windows 11, version 26H2 Evaluation ISO file](https://support.microsoft.com/help/5130867). Compare yours with the line of your language; capital and small letters don't matter. English (en-US) starts with `BC3F2408`, read January 1, 2027. If Microsoft has put out a newer version since, look for the page of that version. If the numbers differ, delete the file and download it again.

2. Check that the name is free: in VirtualBox's list there must be no `Win11-Eval`. If there is an old one, save its results, then rename it there, or the commands below would change the old VM.

   Create the VM. VirtualBox knows what Windows 11 needs, so `--default` already sets EFI, Secure Boot, a virtual TPM 2.0 and 4 GB of memory. Change the two paths first:

```powershell
# Shortcut to VBoxManage, the folder for your VMs, and the ISO
$vb = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$folder = "D:\VirtualBox VMs"
$iso = "D:\ISO\win11-eval.iso"
# Create the VM with VirtualBox's own settings for Windows 11
& $vb createvm --name Win11-Eval --ostype Windows11_64 --basefolder $folder --default --register
# 3 processors; nothing shared between the VM and your PC
& $vb modifyvm Win11-Eval --cpus 3 --clipboard-mode disabled --drag-and-drop disabled --usb-ohci off --usb-ehci off --usb-xhci off
# Card 1 is NAT, for updates. Card 2 is host-only, with its cable unplugged until a lesson needs it
& $vb modifyvm Win11-Eval --nic1 nat --nic2 hostonly --hostonlyadapter2 "VirtualBox Host-Only Ethernet Adapter" --cableconnected2 off
# An 80 GB disk that only takes the space it uses, and the ISO in the DVD drive
& $vb createmedium disk --filename "$folder\Win11-Eval\Win11-Eval.vdi" --size 81920
& $vb storageattach Win11-Eval --storagectl SATA --port 0 --device 0 --type hdd --medium "$folder\Win11-Eval\Win11-Eval.vdi"
& $vb storageattach Win11-Eval --storagectl SATA --port 1 --device 0 --type dvddrive --medium $iso
```

3. Check the settings that count, then start the VM:

```powershell
# Memory, EFI, processors, Secure Boot, the two cards and their cables
& $vb showvminfo Win11-Eval --machinereadable | Select-String '^(memory=|firmware=|cpus=|SecureBoot=|cableconnected|nic[12]=)'
# showvminfo leaves the TPM out, so read it from the VM's own settings file
Select-String TrustedPlatformModule "$folder\Win11-Eval\Win11-Eval.vbox" | ForEach-Object { $_.Line.Trim() }
& $vb startvm Win11-Eval
```

```text
memory=4096
firmware="EFI64"
cpus=3
SecureBoot="on"
cableconnected1="on"
nic1="nat"
cableconnected2="off"
nic2="hostonly"
<TrustedPlatformModule type="v2_0" location=""/>
Waiting for VM "Win11-Eval" to power on...
VM "Win11-Eval" has been successfully started.
```

If `modifyvm` says the host-only adapter doesn't exist, `& $vb list hostonlyifs` prints the name your PC uses.

4. Click into the VM's window and press a key as soon as it says **Press any key to boot from CD or DVD**. If you miss it, close the window with **Power off the machine** and start it again. Then go through setup. The screens below are the ones of the September 2026 file; newer files can differ a little:

   - Language and keyboard: choose yours. Setup option: **Install Windows 11**, and tick that files will be deleted. That means the VM's empty virtual disk, not your PC's.
   - Read the license terms and accept them if you agree. Choose the only disk, then **Install**. The VM restarts by itself several times. Don't press a key at the DVD message now, or setup starts over.
   - Country, keyboard, and **Skip** for a second keyboard.
   - **Let's set things up for your work or school** asks for a Microsoft account. You don't need one: choose **Sign-in options**, then **Domain join instead**. That makes a local account; nothing joins a domain.
   - Name: `labadmin`. Choose a password you use nowhere else. For the three security questions invent answers: real ones don't belong in a lab VM.
   - Privacy settings: switch all of them to **No**, then **Next** and **Accept**.
   - Windows may then install updates for a while (**Getting the latest features and security updates**). Let it finish.

5. In the VM, open **Settings**, **Windows Update**, then choose **Check for updates** and then **Download & install all**, until no such button is left. An entry that only offers **Download & install** under it is optional. Restart when it asks.

6. Shut the VM down from its Start menu and give it one processor for everyday use (see "What you need"):

```powershell
# One processor from now on, then start it again
& $vb modifyvm Win11-Eval --cpus 1
& $vb startvm Win11-Eval
```

7. Install the Guest Additions. They fit the screen to the window, and Lesson 26.8 needs them to copy result files out. On your PC, put their disc in the drive:

```powershell
# The Guest Additions disc that came with your VirtualBox, in place of the Windows ISO
& $vb storageattach Win11-Eval --storagectl SATA --port 1 --device 0 --type dvddrive --medium additions --forceunmount
```

   In the VM, open the DVD drive in File Explorer, run `VBoxWindowsAdditions.exe`, choose **Yes**, then **Next**, **Next** and **Install**. Let it restart the VM at the end.

8. Make the ordinary account the lessons work in. `labadmin` is an administrator; `analyst` is not, so a program you start there gets no administrator rights unless you type labadmin's password. Copy and paste between your PC and the VM is off on purpose, so type the lines; you can leave out those that start with `#`. In the VM, right-click **Start**, open **Terminal (Admin)**, and run:

```powershell
# Ask for the new account's password, so it is not in the command history; don't leave it empty, Lesson 26.8 needs it
$p = Read-Host "Password for analyst" -AsSecureString
# An ordinary local account whose password does not run out during the lab
New-LocalUser -Name analyst -Password $p -PasswordNeverExpires
Add-LocalGroupMember -SID S-1-5-32-545 -Member analyst
# When the evaluation ends
cscript //nologo C:\Windows\System32\slmgr.vbs /xpr
```

   The course's run printed (the day is 90 days after the install):

```text
Name    Enabled Description
----    ------- -----------
analyst True

Windows(R), EnterpriseEval edition:
    Timebased activation will expire 3/31/2027 5:43:10 PM
```

   Sign out, sign in once as `analyst`, and answer the privacy screen as before. If the password is refused, you mistyped it: sign in as `labadmin` and set it again with `Set-LocalUser analyst -Password (Read-Host "Password for analyst" -AsSecureString)`.

9. Shut the VM down from its own Start menu, wait until its window has closed, empty the DVD drive and take the clean snapshot:

```powershell
# Take the disc out of the drive, then keep this state: updated, powered off
& $vb storageattach Win11-Eval --storagectl SATA --port 1 --device 0 --type dvddrive --medium emptydrive
& $vb snapshot Win11-Eval take win11-clean
```

## Isolate it

The VM you have now reaches the internet through card 1. That is right for updates and wrong for a sample. Before any lesson that runs a sample or an attack tool, unplug both virtual cables. Do it while the VM is off, so the VM never starts with a cable in:

```powershell
# Unplug both cables and check what VirtualBox stored
& $vb modifyvm Win11-Eval --cableconnected1 off --cableconnected2 off
& $vb showvminfo Win11-Eval --machinereadable | Select-String '^(cableconnected|nic[1-8]=|clipboard=|draganddrop|usb=|ehci|xhci|SharedFolder)'
# Keep this state as well, then start the VM for the check from inside
& $vb snapshot Win11-Eval take win11-isolated
& $vb startvm Win11-Eval
```

```text
cableconnected1="off"
nic1="nat"
cableconnected2="off"
nic2="hostonly"
nic3="none"
nic4="none"
nic5="none"
nic6="none"
nic7="none"
nic8="none"
clipboard="disabled"
draganddrop="disabled"
usb="off"
ehci="off"
xhci="off"
```

Both cables must say `off`, cards 3 to 8 `none`, the clipboard and drag and drop `disabled`, and no line may start with `SharedFolder`: a shared folder is a way from the VM to your PC.

Now prove it from inside. In the VM, in PowerShell:

```powershell
# Every network card must say Disconnected
Get-NetAdapter | Select-Object Name, Status
# No address from a network: only 169.254 addresses and the VM's own 127.0.0.1
Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress
# No route out
'routes out: ' + @(Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue).Count
# No answer from an address on the internet; this takes up to half a minute
'internet answers: ' + (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
```

```text
Name       Status
----       ------
Ethernet   Disconnected
Ethernet 2 Disconnected

InterfaceAlias              IPAddress
--------------              ---------
Ethernet 2                  169.254.92.21
Ethernet                    169.254.121.251
Loopback Pseudo-Interface 1 127.0.0.1

routes out: 0
internet answers: False
```

Windows gives itself the 169.254 addresses when no network answers; yours have other last numbers.

Shut the VM down and wait until its window has closed.

A check that can only say "isolated" proves nothing, so see it fail once, in the state with the cable in:

```powershell
# Go to the state with card 1's cable in, and start it
& $vb snapshot Win11-Eval restore win11-clean
& $vb startvm Win11-Eval
```

Run the same lines in the VM. There the course's VM said `Up` for the first card, had the address 10.0.2.15 and one route out, and the last line said `True`. Shut it down again, wait, and go back:

```powershell
# Back to the isolated state; both cables must say off again
& $vb snapshot Win11-Eval restore win11-isolated
& $vb showvminfo Win11-Eval --machinereadable | Select-String '^cableconnected'
```

A restored snapshot brings back the cables it was taken with. So check the `cableconnected` lines after every restore, before you start the VM. What unplugged cables don't stop: a program in the VM that breaks out through a fault in VirtualBox itself. Keep VirtualBox up to date, and run only what the lessons give you.

## Verify before starting

On your PC, with the VM off:

```powershell
# The two snapshots, one under the other, with a star at the current one
& $vb snapshot Win11-Eval list
```

```text
   Name: win11-clean (UUID: 97fb41b7-eff2-48c2-a030-90e1e932605e)
      Name: win11-isolated (UUID: cefd2c89-4ae9-4405-983a-7de4756190a0) *
```

For a lesson that needs the network, such as updates or a second VM, go back to `win11-clean` (`& $vb snapshot Win11-Eval restore win11-clean`). For a sample or an attack test, restore `win11-isolated`.

## If the check does not pass

- **Black screen and nothing else when you start the installation:** power the VM off and check that it has 3 or 4 processors, not 2: `& $vb modifyvm Win11-Eval --cpus 3`. See also [Hyper-V and VirtualBox on the same Windows PC](62_hyperv_virtualbox.md).
- **"This PC doesn't currently meet Windows 11 system requirements":** compare step 3's lines with what your VM prints. `type="v2_0"` for the TPM, `SecureBoot="on"`, `firmware="EFI64"`, at least two processors and 4096 MB must all be there. If one is missing, the VM wasn't created with `--ostype Windows11_64` and `--default`: delete it in VirtualBox and repeat step 2.
- **The VM stands still for more than ten minutes, its clock too, and ignores the keyboard:** this happened twice in the course's run with 3 processors, once at the sign-in page of the setup and once after it. `& $vb controlvm Win11-Eval reset` restarts the VM, and setup goes on at the same page. Never do this while it says **Installing** or shows a percentage. Once setup is done, one processor (step 6) is the cure.
- **The screen is black, but the VM runs:** Windows has switched its display off. Press a key.
- **A card says `Up` in the isolation check:** shut the VM down, don't run anything else in it, and repeat "Isolate it".
- **Black desktop, and the VM shuts down every hour:** the 90 days are over. Copy out your results and build a new VM, as the next section says.

## When the 90 days are over

The Windows work of this course stretches from Module 7 to Elective C. Most people need longer than 90 days for that, so expect to build this VM more than once. It is about three hours each time, most of it waiting.

**Write the end date down now.** Step 8 prints it. Put it in your lab notes, next to the VM's name. Before you start a longer Windows lab, look at the date: if the days left won't do, build the new VM first.

**Don't count on a snapshot.** It brings back an older state of the VM, not more days. The course hasn't tested that, and it isn't a way to get a longer evaluation.

**Before you build again:**

1. Copy your results, notes and exported logs out of the old VM.
2. Shut it down. Rename it in VirtualBox, for example to `Win11-Eval-old`, so the commands on this page make a new one. Until you delete it, both take disk space: the new one needs its own 50 GB, plus 8 GB for the ISO.
3. Get the current ISO from Microsoft's page and go through this page from step 1.
4. Delete the old VM only when the new one works and you have opened your copied results on your PC.

Not enough space for both? Then copy your results out, open the copies on your PC to check them, and delete the old VM before you build.

**What goes back in.** Do only the lines whose lesson you have reached:

- **Always:** the ordinary account `analyst` (step 8) and the snapshots `win11-clean` and `win11-isolated`.
- **Lesson 7.5, until you reach 14.1:** Sysmon with that lesson's own small configuration, and the audit settings your next lesson asks for.
- **From Lesson 14.1 on:** Sysmon with the published configuration 14.1 installs, `C:\NorthstarLab\sysmonconfig-export.xml`, in place of the small one. In a new VM install this one straight away. Lesson 14.3 Part 10, Lessons 14.9 and 14.10 and Elective C expect it.
- **Mission 11, Part 2:** the cable of the second network card, and joining the lab domain (step 12 there). The Windows Server evaluation has its own, longer end date.
- **Lesson 14.3:** the Wazuh agent, if you use the Wazuh server.
- **Lesson 15.5:** Invoke-AtomicRedTeam and its tests. Lessons C.1 to C.7 and the Mission of Elective C use them too.
- **Lesson 26.8:** the analysis tools and the snapshot `p6s24-tools-ready`.

Take a new snapshot, with its own name, after each of these. Then you go back one step when something breaks, not to the start.

## Save and stop

Shut Windows down from its own Start menu before you take a snapshot. Copy results out before you restore one, because a restore throws away everything since. Snapshots take disk space: delete those you no longer need in VirtualBox's own snapshot list.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
