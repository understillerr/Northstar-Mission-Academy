# Lesson 1.7: Building a safe practice lab

Module 1: Security orientation · about 90 minutes · status: reviewed · facts checked 2026-10-29

## Why this matters

Picture a new Northstar intern who wants to practice. They download a scanning tool onto their work laptop, point it at what they think is a test server, and run it. The "test server" is actually the lab's shared file server. The scan slows it to a crawl during a grant deadline, the security team gets an alert, and the intern spends the afternoon explaining themselves.

Nothing malicious happened. The intern simply practiced in the wrong place: on a real machine, on a real network, next to real systems.

Every hands-on step in this course happens somewhere you control completely, where a mistake costs you a few minutes instead of someone else's work. That place is your **practice lab**. This lesson teaches the technology a lab is built from, how to keep its traffic away from real networks, and how to set it up so you can break things and undo them. If your computer can't run a lab, it also gives you free browser-based options so nobody is left out.

## Before you start

You don't need much from earlier lessons. This one reuses two things you've already met: the rule from [Law, ethics and permission](01-04_law-and-ethics.md) (Lesson 1.4) that you practice only on systems you own, and the PowerShell window you opened in the Try it of [Controls and how defenders think](01-03_security-controls.md) (Lesson 1.3). Keep your own computer in front of you. The reading changes nothing. The Try it at the end installs one free program you can remove later (WSL2) and takes about 45 to 60 minutes including a restart, so you need an administrator account on the computer. The VirtualBox guest itself is built in Mission 1.

## What you'll be able to do

- Explain what a hypervisor, a virtual machine and a container are, and how they differ.
- Check whether your computer supports hardware virtualization and has room for a lab.
- Choose a guest network mode that keeps practice traffic away from real networks.
- Use snapshots to undo a risky change in a virtual machine.
- Set up WSL2, the course's everyday Linux terminal, and pick a free fallback when your computer can't run virtual machines.

## Hypervisors, virtual machines and containers

### The problem

Security practice involves things you don't want on your everyday computer: deliberately weak systems, attack tools and broken configurations. You could buy a second computer for each, but that is expensive and slow. What you need is a way to run several separate computers on the one you already own, each one disposable.

### Virtual machines and hypervisors

A **virtual machine (VM)** is a complete computer simulated in software: it has its own virtual processor, memory, disk and network card, and it runs its own operating system. From inside, it looks and behaves like a real computer.

The software that creates and runs VMs is a **hypervisor**. It divides the real computer's processor, memory and storage among the VMs and keeps them separate from each other. The real computer is called the **host**, and each VM running on it is a **guest**.

There are two broad kinds of hypervisor:

- A **Type 1 hypervisor** runs directly on the hardware, with operating systems running on top of it. Data centers use these. Microsoft Hyper-V works this way even on a desktop: once enabled, Windows itself runs on top of it.
- A **Type 2 hypervisor** is an ordinary application you install on your existing operating system. Oracle VirtualBox is the common free example.

This course uses VirtualBox for the isolated guests its riskier labs need; most everyday exercises run in WSL2 instead, which the last section sets up. On December 23, 2026 the current release was 7.2.24; the downloads page always names the newest. The base package is free and open source under the GNU General Public License version 3. It runs on Windows, macOS, Linux and Solaris hosts. VirtualBox also offers an optional Extension Pack under a separate personal-use and educational license; this course never requires it.

### Hardware virtualization

Running a full operating system inside software would be very slow if the hypervisor had to translate every instruction. Modern processors include **hardware virtualization** extensions that let guests run most instructions directly on the real processor, safely. Intel calls its version VT-x and AMD calls its version AMD-V. Microsoft's Hyper-V requirements also list Second Level Address Translation (SLAT), a related feature that speeds up the guest's memory access.

Most processors sold in the last decade have these extensions, but computer makers often ship them switched off in the **firmware**, the low-level software (UEFI or BIOS) that starts the computer before the operating system loads. If they're off, VirtualBox won't start a guest at all: it has required hardware virtualization since version 6.1.

### Containers

A **container** is a lighter way to isolate software. The kernel is the core of an operating system: the part that controls the hardware and decides what every program may do. Instead of simulating a whole computer, a container shares the host's kernel and gets its own isolated view of files, processes and network. Containers start in seconds and use little memory, which is why they're popular for running services.

The trade-off is isolation strength. A VM has its own kernel, so a guest that crashes or is compromised still has to get past the hypervisor to affect the host. Containers share the host's kernel, so a kernel flaw can affect every container at once. For this course's purposes:

- **VMs** are the default for anything risky: vulnerable systems, attack tools and anything you didn't write.
- **Containers** are fine for running known, trusted tools quickly. You'll study how they isolate in Module 24.

### Resource exhaustion

Each VM takes a real share of the host's memory, processor and disk while it runs. If the guests together ask for more than the host has, the host slows to a crawl, or the hypervisor refuses to start a guest. This is **resource exhaustion**, and it's the most common reason a beginner's lab "doesn't work."

Plan your lab around three numbers on the host: processor cores, memory and free disk space. What a guest needs depends on what it runs. A text-only Ubuntu Server 24.04 guest installs with about 1.5 GB of memory and 5 GB of disk, though Canonical suggests 3 GB and 25 GB. A Linux guest with a full desktop, like the Ubuntu guest you'll build in Mission 1, needs about 4 GB of memory and 25 GB of disk to be usable (that is this course's recommendation), and the newest Ubuntu desktop release asks for 6 GB of memory. Windows guests want more again. Leave at least half the host's memory for the host itself, and run only the guests a task needs. With 8 GB in total, that means one 4 GB guest and nothing else open: the [VirtualBox setup page](../../Reference_Library/Lab_Setup/02_virtualbox.md) has a plan for it.

### Worked example: checking a machine before building a lab

Here is a real check, run in WSL2 Ubuntu 24.04 on a Windows PC in November 2026 (WSL2 is the course's everyday terminal; the last section sets it up). The command leaves out `lscpu`'s model name line, which names the exact processor; your own check can include it. Your numbers will differ, and so will this machine's from one run to the next in the `used` and `free` columns. You'll run the Windows equivalent on your own computer in Try it.

Read this example now; you'll run its first command yourself in Try it once WSL2 is installed. A few things make the commands readable. A terminal is a window where you type a command and press Enter, and the computer prints its answer as text underneath. Each command starts with a program's name: `lscpu` describes the processor, `free` reports memory, `df` reports disk space, and `grep` prints only the lines that contain a pattern you give it. Extra words starting with a dash are flags, which adjust what the program does: `-h` means "show sizes in units like GB", `-c` makes `grep` count matching lines instead of printing them, and `-E` lets the pattern use `|` to mean "or". The `|` between two commands is a pipe: it hands the first command's output to the second. So the first command below means "describe the processor, then keep only the four lines I care about". `/proc/cpuinfo` is a file Linux provides that lists each processor's details, and the `/` after `df -h` means "the main disk".

**Linux**

```bash
# Describe the processor, keeping only (grep -E, a pattern with alternatives) the CPU count and the virtualization lines
lscpu | grep -E "^(CPU\(s\)|Virtualization|Hypervisor vendor|Virtualization type):"
```

```text
CPU(s):                                  16
Virtualization:                          VT-x
Hypervisor vendor:                       Microsoft
Virtualization type:                     full
```

Read it line by line:

- **CPU(s): 16.** This system has 16 logical processors. A core is one physical processing unit on the chip. Many chips let each core work on two streams of instructions (threads) at once, and the operating system counts each stream as a logical processor. `lscpu` reports cores separately: here 8 cores, each running 2 threads, so 16.
- **Virtualization: VT-x.** The Intel extension is visible to this system. On AMD it reads `AMD-V`.
- **Hypervisor vendor: Microsoft** and **Virtualization type: full.** These lines are the surprise. This Linux system is *itself* a virtual machine, running fully virtualized on Microsoft's hypervisor. That's what WSL2 is. On a physical Linux computer these two lines don't appear.

Next, check whether the hardware virtualization extensions are visible to this operating system. Linux lists them as CPU flags: `vmx` for Intel and `svm` for AMD. The pattern counts the `flags` lines that contain either one as a whole word.

**Linux**

```bash
# Count (-c) the flags lines in /proc/cpuinfo that contain vmx (Intel) or svm (AMD) as a whole word
grep -c -E "^flags.*\<(vmx|svm)\>" /proc/cpuinfo
```

```text
16
```

One matching line per logical processor. A `0` would mean the extension isn't visible here, even if the chip underneath supports it.

Now the memory and disk:

**Linux**

```bash
# Report memory in use and free; -h prints sizes in readable units such as Gi and Mi
free -h
```

```text
               total        used        free      shared  buff/cache   available
Mem:            15Gi       621Mi        13Gi       4.1Mi       1.3Gi        14Gi
Swap:          4.0Gi          0B       4.0Gi
```

**Linux**

```bash
# Report disk space for the drive that holds / (the top of the file system), in readable units (-h)
df -h /
```

```text
Filesystem      Size  Used Avail Use% Mounted on
/dev/sdd       1007G   19G  937G   2% /
```

The `available` column shows about 14 GB of memory, and the root disk shows 937 GB available. Neither is a measurement of the PC. By default WSL2 is allowed half of Windows' memory, so this PC has about twice what's shown. The disk is a virtual disk with a default ceiling of 1 TB; it reports room up to that ceiling whether or not the real drive has it. For the real free disk space, look in Windows.

**Conclusion.** For work inside WSL2 this machine is comfortable: 16 logical processors and about 14 GB of memory to work in. The disk figure tells you nothing until you check Windows. That doesn't settle whether it can host VirtualBox guests, because VirtualBox runs on Windows, not inside WSL2; Try it checks the Windows side. The lesson to take away is the method: check virtualization, memory and disk *before* you download anything, and know which machine your numbers describe.

### Check your understanding

1. In one sentence each, what is the difference between the host, a guest and the hypervisor?
2. A classmate wants to run the course's vulnerable targets in containers because they start faster. Explain why the course uses VMs instead.
3. A learner's laptop has 8 GB of memory. They try to run three guests with 4 GB each, and everything freezes. What happened, and what should they change?

## Guest networks and isolation

### The problem

A VM is only as isolated as its network connection. A guest attached directly to your home network can reach your family's devices, your router and, through the router, the internet. If you run a scanner in that guest, it scans the real network. If you run a deliberately vulnerable system there, anything on the network can attack it. The intern in this lesson's opening scenario made exactly this mistake without a VM at all.

### The network modes

Every hypervisor lets you choose how each guest's virtual network card connects. Two terms first. Your LAN (local area network) is the network inside your home: the devices joined to your router, the box that connects them to each other and to the internet. Port forwarding is a rule you add on purpose that passes one specific kind of incoming connection through to a guest; without such a rule, nothing outside can start a connection to it. VirtualBox's manual describes these main modes:

| Mode | What it does | Guest reaches host | Host reaches guest | Guests reach each other | Guest reaches LAN and internet | LAN reaches guest |
| --- | --- | --- | --- | --- | --- | --- |
| Not attached | A network card with no cable | No | No | No | No | No |
| NAT | VirtualBox acts as a router; the guest is hidden behind it | Yes | Only with port forwarding | No | Yes | Only with port forwarding |
| NAT Network | Like NAT, but guests on the same NAT network can see each other | Yes | Only with port forwarding | Yes | Yes | Only with port forwarding |
| Bridged | The guest joins your real network like another physical device | Yes | Yes | Yes | Yes | Yes |
| Internal | A private network between selected guests only | No | No | Yes | No | No |
| Host-only | A private network between the guests and the host | Yes | Yes | Yes | No | No |

**NAT** (Network Address Translation) is VirtualBox's default for new VMs. It's convenient for downloading updates, but anything in the guest that reaches out goes to the real internet, and it can reach the other devices on your home network too.

**Bridged** mode puts the guest directly on your real network. It's the mode to avoid for security practice, because it gives a vulnerable or hostile guest the same reach as any device in your home.

**Internal** and **host-only** networks have no route to your real network or the internet. They are the right choice for attack labs, with one difference that matters.

Host-only lets your host and the guests reach each other, which is handy for copying files or using a browser on the host. It also means the guest can reach your host, so anything running in the guest has your own computer in range. That's acceptable for the course's supplied exercises, but it's a reason to prefer internal for a sample you know nothing about.

Internal is the strictest: even the host can't be reached. It has a catch for beginners. VirtualBox hands out network addresses automatically on a host-only network, but not on an internal one, so two new guests on an internal network have no addresses and can't talk until you set addresses yourself. A later module teaches that. Until then, use host-only, and don't read a silent internal network as a broken lab.

### A safe pattern

Most labs in this course use one pattern:

1. Give the guests a host-only or internal network for the exercise.
2. When a guest needs updates or new software, switch it to NAT, update, then switch back before the exercise.
3. Never use bridged mode for anything vulnerable or anything that runs attack tools.

The picture shows the host-only lab this pattern builds.

![Your computer, the host, runs VirtualBox. Inside it a host-only network holds an attacker guest and a target guest. The guests reach each other and the host, but they have no route to the home network or the internet, so ping and curl from a guest fail.](assets/01-07-host-only-lab.svg)

**Network isolation** means keeping a lab's traffic on networks that can't reach anything you don't own. It's the single most important lab setting, because it turns most mistakes into non-events.

### Worked example: choosing modes for a two-guest lab

You'll need this in a later module. You have two guests: an attacker guest with scanning tools and a deliberately vulnerable target. The goal is to scan the target. Which modes?

**Step 1: List what must talk.** The attacker must reach the target. That rules out not attached.

**Step 2: List what must not.** Neither guest should reach your home network or the internet during the exercise. That rules out bridged (full LAN access) and NAT or NAT Network (internet access).

**Step 3: Choose between what's left.** Internal and host-only both connect guests without outside access. If you want to copy results to your host, choose host-only. If you don't, choose internal for the strictest isolation.

**Step 4: Plan the exception.** The attacker guest needs its tools installed first. Install them on NAT before the exercise, then switch both guests to the private network and confirm the change before you start scanning.

**Step 5: Verify, don't assume.** From the attacker guest's terminal, run two checks:

**Linux**

```bash
# List the paths this guest knows to other networks (an isolated guest has no "default" line)
ip route
# Send 3 test messages (-c 3) to an address on the internet; on an isolated guest this must fail
ping -c 3 1.1.1.1
```

`ip route` lists the paths the guest knows to other networks, and `ping -c 3` sends three test messages to an address on the internet. On an isolated guest, `ip route` has no line starting with `default`, and the ping fails at once; on this course's isolated guest (Ubuntu 24.04.5 on a host-only network in VirtualBox 7.2.10, November 12, 2026) it printed `ping: connect: Network is unreachable`. If the ping gets replies, the guest is not isolated, and you fix that before running anything. You'll run both commands on your own guest in Mission 1.

### Check your understanding

4. A classmate set their vulnerable target VM to bridged mode so it gets an address like their other devices. Explain to them what that exposes.
5. A classmate picked internal mode so two guests can talk, but now can't open the target's web page from the host. Explain which mode they need and why.
6. A classmate worries that devices on their home network can reach a guest in NAT mode. Explain whether they can, and what would have to change.

## Setting up the lab safely

### The problem

You now know what a lab is made of. Setting one up still has three practical hurdles. Hardware virtualization may be switched off. Mistakes inside a guest can wreck hours of setup. And some computers can't run VMs at all. Each has a fix.

### Enabling hardware virtualization in firmware

If your checks show virtualization disabled, you'll need to turn it on in firmware. The steps vary by manufacturer, but the pattern is the same:

1. Open this page, and your computer maker's support page for your model, on a phone or a second device. You can't read them on the computer while it's in firmware setup.
2. Save your work. On Windows 11, open Settings, choose System, then Recovery, and next to Advanced startup click Restart now. On the blue screen that appears, choose Troubleshoot, then Advanced options, then the UEFI firmware settings option, then Restart. The computer restarts into firmware setup. This route works even when the computer starts too fast to catch a key press.
3. If that option isn't there, restart and press your manufacturer's setup key repeatedly as soon as the screen lights up (often F2, F10, F12 or Delete; check your computer maker's support page for your model).
4. Find the setting, usually under a menu named Advanced, CPU Configuration or Security. Intel systems call it Intel Virtualization Technology or VT-x; AMD systems call it SVM Mode or AMD-V. Firmware menus are usually driven by the arrow keys and Enter, and the keys are listed on screen.
5. Set it to Enabled, then choose Save and Exit (often F10). The computer restarts into Windows as usual.

If you can't find the setting, or it's greyed out, or firmware setup asks for a password you don't have, don't hunt through other menus. Exit without saving and use the no-VM fallback below. If your drive is encrypted with BitLocker or device encryption, then as a precaution, know where your recovery key is before you change anything in firmware.

Change only that one setting. Firmware controls how your computer starts; if you're unsure about anything else on the screen, leave it alone.

On Windows, you can check the result without restarting into firmware. Microsoft's documentation says to run `systeminfo` and read its Hyper-V Requirements section:

**Windows PowerShell**

```powershell
# Print this computer's system summary; read the Hyper-V Requirements section near the end
systeminfo
```

Near the end of the output, find **Hyper-V Requirements**. On a computer ready for virtualization, each item in that section reads Yes, including the one about virtualization being enabled in firmware. If instead it says a hypervisor has been detected, Hyper-V or a related Windows feature is already running, which also means virtualization is on.

Here is the end of the real output from a Windows PC where that's the case:

```text
Hyper-V Requirements:          A hypervisor has been detected. Features required for Hyper-V will not be displayed.
```

Windows hides the individual Yes and No lines here because a hypervisor is already using the hardware virtualization features. You don't need to change anything in firmware on a computer that shows this.

There is one side effect, and in this course you should expect it. WSL2 needs the Windows hypervisor, so installing WSL2 switches it on, on every edition of Windows including Home. (Home can run the hypervisor itself; what it lacks is the full Hyper-V product for creating your own VMs.) From then on `systeminfo` shows the "hypervisor has been detected" message. While a Windows hypervisor holds the virtualization features, VirtualBox can't use them directly, so it runs its guests through Hyper-V instead. On the PC above, VirtualBox 7.2.10 wrote this line in the VM's log file (`VBox.log`, under Show Log in the Machine menu) and showed a green turtle icon in the VM window's status bar, which Oracle's manual says means a native hypervisor such as Hyper-V is running on the host:

```text
HM: HMR3Init: Attempting fall back to NEM: VT-x is not available
```

NEM is VirtualBox's name for running through the native Windows hypervisor. Guests work this way, but Oracle describes the arrangement as experimental and warns that some hosts see significant slowdowns, so if your guests crawl, this is the likely reason. The green turtle is normal on a course machine; it is not a fault to fix. Don't turn off Windows security features to speed up your guests unless you understand what those features protect.

A note on Windows editions: Microsoft's own hypervisor, Hyper-V, can be enabled only on the Pro and Enterprise editions of Windows 10 and Windows 11, not on Home. That's one reason this course uses VirtualBox for its guests: it runs on any edition. WSL2 installs on Home too; Microsoft's install page asks only for Windows 10 version 2004 or later, or Windows 11.

### Snapshots: your safety net

A **snapshot** saves the complete state of a VM at a moment in time: its disk, its settings (including which network mode it's on) and, if the VM is running, its memory. Later, you can restore it and the VM returns exactly to that moment, as if nothing after it had happened.

Snapshots change how you practice. Before any risky step, such as installing an unknown tool, changing a security setting or running an exercise, take a snapshot and give it a clear name. If the step goes wrong, restore and try again in seconds.

Three limits to know:

- **Snapshots are not backups.** They live with the VM's files on the same disk. If that disk fails, the snapshots go with it.
- **Snapshots grow.** Each one records changes since the last, so a long chain eats disk space. Delete the ones you no longer need.
- **Snapshots restore settings too.** Restoring a snapshot puts the VM's settings back to what they were when you took it. If you took `01-clean-updated` on NAT and restore it later, the guest is on NAT again, even if you isolated it afterward. After every restore, open the guest's network settings and check the mode before you start it.

### Your everyday terminal: WSL2

Most exercises from Module 2 on don't need an isolated guest. They read files, run the course's own scripts and build small labs as an ordinary user. The course runs those in WSL2 (Windows Subsystem for Linux, version 2) with Ubuntu 24.04. Microsoft describes WSL 2 as a Linux kernel running inside a lightweight utility virtual machine, which is why the first worked example showed `Hypervisor vendor: Microsoft`.

You'll install it in Try it. These are the steps.

1. Open PowerShell as administrator. Click Start, type `powershell`, right-click Windows PowerShell and choose Run as administrator. Windows asks whether to allow the app to make changes; choose Yes. The window's title bar now starts with "Administrator". Installing WSL2 changes Windows features, which an ordinary window isn't allowed to do.
2. Run the install command below. `wsl` is the program that manages WSL, `--install` tells it to switch on the Windows features it needs and download a Linux system, and `-d Ubuntu-24.04` names which distribution (a packaged version of Linux, such as Ubuntu or Debian) to install.

**Windows PowerShell**
```
# Install WSL and the Ubuntu 24.04 distribution (-d picks it)
wsl --install -d Ubuntu-24.04
```

3. Wait. You'll see progress messages as it downloads, then a message asking you to restart. Save your work and restart Windows.
4. After the restart, open Start and click the Ubuntu entry if an Ubuntu window hasn't opened by itself. Ubuntu asks you to create a Linux user name (lowercase, no spaces) and a password; that ordinary account is the one the labs expect. Nothing appears on screen while you type the password, not even dots. That's normal: type it, press Enter, and type it again. This account is separate from your Windows account, and it can run administrator commands with `sudo`, which later lessons explain.
5. You should end at a line that looks like `yourname@computername:~$`. That line is the Linux prompt: it means the terminal is waiting for a command, and your everyday terminal is ready. To come back to it later, open Start and click the Ubuntu entry.

If it fails:

- **The name isn't accepted.** Run `wsl --list --online` to see the exact names available, and use the one for Ubuntu 24.04.
- **The download sits at 0.0%.** Microsoft's install page says to run `wsl --install --web-download -d Ubuntu-24.04` instead, which downloads the distribution first and then installs it.
- **An error mentions virtualization or the Virtual Machine Platform.** Hardware virtualization is probably off. Go back to "Enabling hardware virtualization in firmware," turn it on, and run the install command again.
- **Windows says you need administrator rights, or the permission prompt asks for a password you don't have.** The computer is managed by someone else. Use the no-VM fallback below.
- **Nothing happens after the restart.** Open Start, click the Ubuntu entry, and continue from step 4.

Microsoft's install page lists Windows 10 version 2004 or later, or Windows 11, and sets new installs to WSL 2.

WSL2 is convenient, not isolated:

- It uses NAT networking by default, so programs in it can reach the internet, like a VirtualBox guest on NAT.
- It can start Windows programs: typing `notepad.exe` at its prompt opens Notepad on Windows, and your `C:` drive appears at `/mnt/c`.

So WSL2 is for trusted tools and the course's own scripts. On a Mac or a Linux computer there's no WSL: later Linux labs run in an Ubuntu 24.04 guest, or on your own Linux system as an ordinary user.

### The safety rules for this course

Every lab in this course follows these rules:

1. Attack tools, vulnerable systems and any sample you didn't write run only in isolated guests, on internal or host-only networks. The one exception is WSL2 as an ordinary user, and only where a lesson says so and supplies its own controls, such as Module 26's sandbox script, because WSL2 can reach the internet and your Windows files.
2. Take a named snapshot before every risky step.
3. Target only systems you own or the course's supplied data. Scanning or testing someone else's system, even "just looking," can be a crime.

### The no-VM fallback

Some computers can't run a lab: a school-managed laptop with locked firmware, a machine with 4 GB of memory, or one whose firmware hides virtualization. You can still do almost every exercise in this course, in two ways.

First, many labs and Missions offer a **supplied-data route**: files or outputs from a real run that you analyze without running the tools yourself. Where a lesson has one, it says so.

Second, browser-based environments give you a real Linux machine without installing anything. As of January 2027:

- **GitHub Codespaces** gives each free personal GitHub account 120 core hours of compute and 15 GB of storage a month. GitHub's documentation says that if your account has no payment method on file, usage is blocked once you use up the quota, so you can't be charged by accident. The smallest machine has 2 cores and uses 2 core hours for every hour it runs, so the free quota gives about 60 hours of use a month on it. A GitHub account (email sign-up) is required. Starting one is described below.
- **Killercoda** runs short interactive scenarios in the browser. Its free membership costs nothing, and each environment lasts up to one hour before it's deleted. But its FAQ now says that new accounts must add a payment card once, as a check against abuse; nothing is charged. This course never needs a card, so don't add one for it: use WebVM, a Codespace or the supplied data.

Both need an email account. **WebVM needs no account and no card, so try it first for plain commands.** It runs an unmodified Debian Linux entirely inside your browser tab, with no setup. Open [webvm.io](https://webvm.io) and wait for the prompt. You sign in only if you want internet access inside it. It's slower and more limited: `ping` doesn't work in it. Without a sign-in it has no internet access. With a free BrowserPod sign-in it reaches only package managers and GitHub; full access there is a paid plan, which this course never needs. You work as an ordinary user named `user`. `sudo` isn't installed: type `su` to become the administrator (root), with the password that the welcome text shows. It suits practicing ordinary commands. None of these is a place for attack tools against outside targets: their own terms limit what you may do, and the safety rules above still apply.

**To start a Codespace:**

1. Sign in at github.com with your free account, then open [github.com/codespaces](https://github.com/codespaces).
2. Next to "Explore quick start templates", click **See all**. On the **Blank** template, click **Use this template**.
3. An editor opens in the browser. Type in the terminal at the bottom. If you don't see one, open the menu and choose **Terminal**, then **New Terminal**.
4. Check what you have: `grep PRETTY_NAME /etc/os-release`, `python3 --version` and `sudo -v`. Run `sudo apt update` before you install anything.
5. When you stop, save your files to your own computer. Then open github.com/codespaces again, click the three dots beside the Codespace and choose **Stop codespace**. Closing the browser tab doesn't stop it. An idle one stops by itself after 30 minutes by default, and a stopped one is deleted after 30 days by default.

Don't add a payment method. If your GitHub account already has one, check in its billing settings that the Codespaces budget is $0. These steps come from GitHub's own pages; nobody has clicked through them for this course. The standard image is Ubuntu, and its `python3` is newer than the 3.12 this course uses, so small differences in output are normal.

### Worked example: a first snapshot routine

Here is the routine you'll use in every lab, shown with a Linux guest in VirtualBox.

**Step 1: Build and update.** Create the guest, install its operating system, and update it with the network in NAT mode.

**Step 2: Take a baseline snapshot.** Shut the guest down, then in VirtualBox choose the VM, open Snapshots, and take one named `01-clean-updated`. Shutting down first makes the snapshot smaller, because it doesn't need to save memory.

**Step 3: Isolate.** Switch the guest's network to host-only or internal. Start it and confirm the isolation with the two commands from the network worked example (`ip route` and `ping -c 3 1.1.1.1`).

**Step 4: Snapshot before the risk.** Take a second snapshot, `02-isolated-before-exercise`.

**Step 5: Practice.** Do the exercise. Break things freely.

**Step 6: Restore.** When you're done, or if anything goes wrong, restore `02-isolated-before-exercise`. You're back to a clean, isolated starting point in seconds, ready for the next attempt.

The names matter. Six months from now, `snapshot 4` tells you nothing; `02-isolated-before-exercise` tells you exactly where you'll land.

### Check your understanding

7. Why should you change only the virtualization setting when you're in firmware setup?
8. A classmate says they don't need backups because they take snapshots. Explain to them what snapshots can't save them from.
9. Your laptop can't run VMs. Name three ways you can still do this course's labs, and which browser option needs no account.

## Common mistakes

**Practicing on the real network.** Running tools on your everyday computer or in a bridged guest puts real devices in range. Use internal or host-only networks for anything risky, and verify the isolation before you start.

**Leaving a guest on NAT after updating.** NAT is the default and it works, so it's easy to forget. A guest on NAT can reach the internet, so an attack tool in it can too. Make switching to the private network part of your routine, then check it.

**Starting too many guests.** Each guest takes real memory. If the host freezes, shut down guests you aren't using and lower their memory settings. Leave at least half the host's memory for the host.

**Skipping the snapshot.** "It's a quick change" is how hours of setup get lost. Taking a snapshot costs seconds. Take one before every risky step and name it clearly.

**Treating containers or WSL2 as equal to an isolated VM.** Containers share the host's kernel, and WSL2 can reach the internet and your Windows files. Both are fine for trusted tools, but anything vulnerable or untrusted goes in an isolated VM unless a lesson says otherwise and gives its own controls.

## Try it

This takes 45 to 60 minutes, including one restart. It installs one thing, WSL2. Keep a notebook open and write down what you see as you go, with the time. Mission 1 builds the VirtualBox guest and reuses your notes from here.

If you're on a Mac or a Linux computer, do Part A with the Mac or Linux notes, then Parts B and D, and skip Part C. If Part B tells you this computer can't host a guest, do Parts A to D and then Part E. Skip Part C as well if virtualization is missing or locked, because WSL2 needs it too.

**Part A: Check your host (practices outcome 2).**

1. Open PowerShell. Click Start, type `powershell`, and click Windows PowerShell. A window opens with a line ending in `>`. That line is the prompt: it means the window is waiting for a command. Type a command and press Enter to run it.
2. Run `systeminfo`, the same command shown under "Enabling hardware virtualization in firmware." It takes several seconds and prints a long list. Look only at the last block, Hyper-V Requirements, and copy it into your notebook. You'll see one of three things:
    - Every line says Yes. Virtualization is on and nothing is using it yet.
    - One message saying a hypervisor has been detected, like the captured output in that section. Virtualization is on and Windows is already using it.
    - A No on the line about firmware. Virtualization is switched off. Follow the firmware steps in that section, then run `systeminfo` again. If the setting is missing or locked (common on school and work laptops), do Parts B and D on paper, skip Part C, and finish with Part E.
3. Open Task Manager (press Ctrl+Shift+Esc) and click Performance. Write down your total memory (click Memory) and your cores and logical processors (click CPU). Then open File Explorer, click This PC, and write down the free space on drive C:.

On a Mac: open the Apple menu and choose About This Mac. Write down whether the chip is Intel or Apple, and the memory. On Linux: run the `lscpu`, `free -h` and `df -h /` commands from the first worked example.

**Part B: Decide (practices outcomes 1 and 2).**

4. Write one sentence each, in your own words: in the lab you'll build in Mission 1, what is the host, what is the guest, and which program is the hypervisor? Then one more: why does the course put a deliberately vulnerable system in a VM and not in a container?
5. Decide whether this computer can host a guest. The course's desktop guest needs about 4 GB of memory and 25 GB of disk, plus room for snapshots. Use this rule: at least 8 GB of total memory, at least 40 GB of free disk, and virtualization on. A computer sold with 8 GB counts, also when it shows a little less, such as 7.8 GB; run the guest alone there, with WSL2 shut down. That is enough for Mission 1; later labs need more. [What computer you need](../../Reference_Library/Lab_Setup/00_Shared_Setup.md) lists every lab with its memory and disk, and what to do without it. Write down your decision and the numbers behind it.

**Part C: Install WSL2, your everyday terminal (practices outcome 5, Windows only).**

6. Follow the numbered steps under "Your everyday terminal: WSL2": open PowerShell as administrator, run the install command, restart, and create your Linux user name and password. If a step fails, use the "If it fails" list there.
7. Prove it worked. Open PowerShell again (an ordinary window is enough) and run:

    **Windows PowerShell**

    ```powershell
    # List the installed WSL distributions with their state and WSL version (--verbose)
    wsl --list --verbose
    ```

    ```text
      NAME              STATE           VERSION
    * Ubuntu-24.04      Stopped         2
    ```

    That is the output on the PC used for this course (it lists one more distribution, left out here). Look for a line naming Ubuntu-24.04 with a 2 in the VERSION column. STATE reads Running while an Ubuntu window is open. The 2 means it runs as WSL 2.
8. Now check from the inside. In the Ubuntu window, run:

    **Linux**

    ```bash
    # Print the line of /etc/os-release that names this Linux system
    grep PRETTY_NAME /etc/os-release
    ```

    `grep` prints the lines of a file that contain the text you give it. Here it prints the one line of the file `/etc/os-release` that names the system. It should name Ubuntu 24.04. Copy this output and the output of step 7 into your notebook; Mission 1 asks for them.
9. Run the first worked example's `lscpu` command yourself in the Ubuntu window and compare your output with the lesson's. Which two lines tell you that this Linux system is itself a virtual machine?
10. Run `systeminfo` in PowerShell once more and compare the Hyper-V Requirements block with what you copied in step 2. If it changed, write down why. The firmware section explains it.

**Part D: Plan the guest's network and snapshots (practices outcomes 3 and 4, on paper).**

11. Mission 1 has you build one Ubuntu guest, update it, isolate it and prove the isolation. Name the network mode you'll use while it updates and the mode you'll switch it to afterward, with one sentence of reasoning for each. Use the table and "A safe pattern."
12. The Mission's first snapshot, `01-clean-updated`, is taken while the guest is still on NAT. Its second, `02-isolated-before-exercise`, is taken after you isolate it. Weeks later an exercise goes wrong. Which snapshot do you restore to undo it, and what do you check before you start the guest again?
13. Suppose you restore `01-clean-updated` instead. Which network mode is the guest on now, and why does that matter?

**Part E: If this computer can't host a guest (practices outcome 5).**

14. Write two sentences on why it can't, quoting your numbers from Part A.
15. Pick one fallback from "The no-VM fallback" and write down why it fits you: do you have an email account you're willing to register, do you need `sudo` or `ping`, and how long are your study sessions?
16. Open it and run `grep PRETTY_NAME /etc/os-release`. Write down the output and the time.
17. A browser lab can reach the internet. Which of the course's three safety rules does that affect, and what does it rule out doing there?

## Summary

- A practice lab is a place you control completely, where mistakes cost you minutes and affect no one else.
- A hypervisor runs virtual machines (guests) on a real computer (the host). VirtualBox is free, open source and runs on any Windows edition; Hyper-V needs Windows Pro or Enterprise.
- Hardware virtualization (VT-x or AMD-V) must be on in firmware before VirtualBox will start a guest.
- Containers share the host kernel, and WSL2 Ubuntu 24.04, the course's everyday terminal, is a lightweight VM with internet access that can also open your Windows files and start Windows programs. Use an isolated VM for anything risky or untrusted.
- Plan around cores, memory and disk to avoid resource exhaustion.
- Use internal or host-only networks for attack labs, NAT only for updates, and never bridged mode for anything vulnerable.
- Snapshot before every risky step. Snapshots are not backups.
- With no VM support, use the supplied-data routes, WebVM or GitHub Codespaces; none of them needs a payment card.

### Key terms

- **Practice lab:** A set of systems you own and control completely, used for hands-on security practice.
- **Virtual machine (VM):** A complete computer simulated in software, with its own virtual hardware and operating system.
- **Hypervisor:** Software that creates and runs virtual machines and keeps them separate.
- **Host:** The real computer a hypervisor runs on.
- **Guest:** A virtual machine running on a host.
- **Type 1 hypervisor:** A hypervisor that runs directly on the hardware, with operating systems on top of it.
- **Type 2 hypervisor:** A hypervisor installed as an application on an existing operating system.
- **Hardware virtualization:** Processor extensions (Intel VT-x, AMD-V) that let guests run instructions directly and safely on the real processor.
- **Firmware:** The low-level software (UEFI or BIOS) that starts a computer before the operating system loads.
- **Container:** An isolated environment that shares the host's operating system kernel.
- **Resource exhaustion:** When running workloads demand more memory, processor or disk than the host has.
- **Network isolation:** Keeping a lab's traffic on networks that can't reach anything you don't own.
- **Snapshot:** A saved state of a virtual machine (its disk, its settings and, if it was running, its memory) that you can restore later.
- **Supplied-data route:** A version of a lab that uses provided files from a real run instead of running the tools yourself.

## Check your answers

1. **The host is the real computer; a guest is a virtual machine running on it; the hypervisor is the software that runs the guests and keeps them apart.**
2. **Because VMs isolate more strongly.** Each VM has its own kernel, so a compromised guest still has to get past the hypervisor. Containers share the host's kernel, so a kernel flaw can reach the host and every other container.
3. **Resource exhaustion.** Three guests at 4 GB each ask for 12 GB on an 8 GB host, leaving nothing for the host. Run one guest at a time, or lower each guest's memory, and keep about 4 GB for the host.
4. **Because it puts the guest on your real network.** Every device on that network can reach the vulnerable guest, and if it's compromised, it can reach them.
5. **Host-only.** It connects the guests to each other and to your host, with no outside access. Internal would connect the guests but block your host, so your browser couldn't open the page.
6. **No.** NAT hides the guest behind VirtualBox's router. A device on your LAN can reach it only if you set up port forwarding for that connection.
7. **Because firmware controls how the computer starts.** Changing a setting you don't understand can stop the computer from booting or weaken its security. Change the one setting you came for.
8. **Snapshots live on the same disk as the VM.** If that disk fails or the VM's files are deleted, the snapshots are lost too. A backup is a copy kept somewhere else.
9. **The supplied-data route, WebVM and GitHub Codespaces.** WebVM needs no account; Codespaces needs a free GitHub account created with an email address, and no payment card. Killercoda is a browser lab too, but it asks new accounts for a card.

**Try it answers.**

- **Part A.** On Windows, a computer ready for a lab shows Yes on every Hyper-V Requirements line, or a message that a hypervisor has been detected. A No on the firmware line means you'll enable virtualization in firmware first. On Linux, a physical machine that's ready shows `Virtualization: VT-x` or `AMD-V` and a non-zero `grep` count. On a Mac, an Intel processor uses VirtualBox's normal macOS build. An Apple processor (Apple silicon) needs the separate macOS / Apple Silicon build and an Ubuntu download built for ARM64, the processor family Apple's chips belong to: Oracle's 7.2 release notes say x86_64 VMs (the Intel and AMD family, also labeled amd64) won't run on an Arm64 host, so the usual amd64 download won't start there. Take the file with the highest number that ends in `desktop-arm64.iso` instead; the [Ubuntu setup page](../../Reference_Library/Lab_Setup/03_ubuntu.md), step 1, says where and how to check it. Nobody has tried the course on a Mac.
- **Part B.** The host is your physical computer, the guest is the Ubuntu VM, and the hypervisor is VirtualBox. A VM has its own kernel, so a compromised guest still has to get past the hypervisor; containers share the host's kernel. A strong decision uses the numbers, for example: "16 GB of memory and 120 GB free, so one 4 GB, 25 GB guest fits with room for snapshots." Disk is often the real limit.
- **Part C.** The list shows Ubuntu-24.04 with VERSION 2, and `PRETTY_NAME` names Ubuntu 24.04. `Hypervisor vendor: Microsoft` and `Virtualization type: full` are the two lines that show WSL2 is a virtual machine; your numbers describe that virtual machine, not the whole PC. After the install, `systeminfo` normally reports that a hypervisor has been detected, because WSL2 switches on the Windows hypervisor.
- **Part D.** NAT while it updates, because the guest needs the internet and isn't running anything risky yet. Host-only afterward: no route to your home network or the internet, and VirtualBox hands out addresses on it automatically. Internal is also a correct answer if you say that you'd have to set addresses yourself. To undo the exercise, restore `02-isolated-before-exercise`, then check the network mode in the guest's settings before you start it. Restoring `01-clean-updated` puts the guest back on NAT, because a snapshot stores settings too. That matters because a guest you believe is isolated could reach the internet and your home network.
- **Part E.** Any of the fallbacks is acceptable with a reason. Safety rule 1 is the one affected: a browser lab is not isolated, so attack tools, vulnerable systems and unknown samples stay out of it.

## Sources and further reading

- Oracle, [VirtualBox Downloads](https://www.virtualbox.org/wiki/Downloads) (GPLv3 base package, PUEL Extension Pack), accessed October 29, 2026; current version 7.2.24, read December 23, 2026.
- Oracle, [VirtualBox 7.2 User Guide: Working with Virtual Machines](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/working-with-vms.html) (green turtle status icon: a native hypervisor such as Hyper-V is running), [Using Hyper-V with Oracle VM VirtualBox](https://docs.oracle.com/en/virtualization/virtualbox/6.0/admin/hyperv-support.html) (some hosts see significant performance degradation) and the [7.2 release notes](https://docs.oracle.com/en/virtualization/virtualbox/7.2/relnotes/relnotes-rn-features.html) (x86_64 VMs won't run on an Arm64 host), checked November 9, 2026. The `VBox.log` line is from a Windows 11 PC running VirtualBox 7.2.10 with a Windows hypervisor active.
- Oracle, [VirtualBox User Guide: Virtual Networking](https://www.virtualbox.org/manual/topics/networkingdetails.html) (network modes, access table, NAT as default).
- Microsoft, [Install Hyper-V](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/get-started/install-hyper-v) (supported editions; not available on Windows Home) and [System requirements for Hyper-V](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/host-hardware-requirements) (SLAT, firmware virtualization, checking with `systeminfo`).
- GitHub, [About billing for GitHub Codespaces](https://docs.github.com/en/billing/concepts/product-billing/github-codespaces) (free quota; usage blocked without a payment method), [Creating a codespace from a template](https://docs.github.com/en/codespaces/developing-in-a-codespace/creating-a-codespace-from-a-template), [Understanding the codespace lifecycle](https://docs.github.com/en/codespaces/about-codespaces/understanding-the-codespace-lifecycle) and [Stopping and starting a codespace](https://docs.github.com/en/codespaces/developing-in-a-codespace/stopping-and-starting-a-codespace), accessed January 2, 2027. Development Containers, [the universal image](https://github.com/devcontainers/images/tree/main/src/universal) (the standard image: Ubuntu, Python 3.14 and 3.13).
- Killercoda, [FAQ](https://killercoda.com/faq) (free membership, one-hour environments, a payment card once for new accounts), accessed January 1, 2027.
- Leaning Technologies, [WebVM](https://github.com/leaningtech/webvm) (unmodified Debian running client-side in the browser, no setup; a sign-in only for internet access; what the free plan reaches) and its [configuration file](https://github.com/leaningtech/webvm/blob/main/config_public_terminal.js) for the public terminal (the user `user`; the welcome text names `su`), read January 2, 2027.
- Microsoft, [How to install Linux on Windows with WSL](https://learn.microsoft.com/en-us/windows/wsl/install) (`wsl --install`, `-d` for a distribution, `--list --online`, Windows 10 version 2004 or later or Windows 11, WSL 2 by default), [Comparing WSL versions](https://learn.microsoft.com/en-us/windows/wsl/compare-versions) (lightweight utility VM), [Accessing network applications with WSL](https://learn.microsoft.com/en-us/windows/wsl/networking) (NAT by default) and [Working across Windows and Linux file systems](https://learn.microsoft.com/en-us/windows/wsl/filesystems) (running `notepad.exe` from WSL, `/mnt/c`), accessed November 8, 2026.
- Microsoft, [Enable virtualization on Windows](https://support.microsoft.com/en-us/windows/enable-virtualization-on-windows-c5578302-6e43-4b4b-a449-8ced115f58e1) (reaching UEFI settings from Windows 11), [Set up a WSL development environment](https://learn.microsoft.com/en-us/windows/wsl/setup/environment) (first Linux user account, no echo while typing the password) and [Advanced settings configuration in WSL](https://learn.microsoft.com/en-us/windows/wsl/wsl-config) (default memory share and virtual disk size), accessed November 12, 2026.
- Oracle, [VirtualBox 6.1 release notes](https://docs.oracle.com/en/virtualization/virtualbox/6.1/relnotes/rn-features.html) (software virtualization retired; hardware virtualization required) and the 7.2 User Guide's Snapshots section in Working with Virtual Machines, linked above (a snapshot keeps the VM settings and restores them), accessed November 12, 2026.
- Canonical, [Download Ubuntu Desktop](https://ubuntu.com/download/desktop) (Ubuntu 26.04.1 LTS asks for 6 GB of memory and 25 GB of disk) and [Ubuntu Server system requirements](https://ubuntu.com/server/docs/reference/installation/system-requirements/), accessed November 12, 2026.
- AMD, [Build a Private Cloud with AMD Ryzen AI Max](https://www.amd.com/en/developer/resources/technical-articles/2026/gpu-passthrough-on-proxmox-ve.html), accessed November 17, 2026: the firmware setting is named SVM (AMD Secure Virtual Machine) or AMD-V.
- Further reading: the full [VirtualBox User Guide](https://www.virtualbox.org/manual/), chapters on snapshots and networking.

---

Previous: [Writing up your work](01-06_technical-writing.md) (Lesson 1.6)

[Module 1 overview](00_Module_overview.md)

Next: [Mission 1](99_Mission.md)
