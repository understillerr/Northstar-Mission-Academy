# Lesson 3.8: Storage, kernel, network and services

Module 3: Linux fundamentals · about 100 minutes · status: reviewed · facts checked 2026-12-02

## Why this matters

A USB drive turns up in Northstar Research's evidence locker with a note: "found plugged into the lab server". Tomas, the junior analyst, has to answer four questions before lunch. What storage does the server see, and what's mounted where? Which kernel modules are loaded, and could one have been added? Has anyone changed the server's network identity, its MAC address or its name lookups? And the server runs a small Apache web page backed by a MariaDB database: is either one reachable from the network when it shouldn't be?

Each question is answered with a handful of standard commands, and each of those commands reads state that an attacker would like to change: a mounted filesystem, a loaded module, a kernel setting, a hosts file, a listening service. This lesson teaches the commands as an administrator uses them, and points out what a defender looks for in their output.

## Before you start

This lesson builds on:

- [Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5): partitions, filesystems, mounting and mount options such as `noexec`.
- [The shell and the filesystem](03-01_linux-shell.md) (Lesson 3.1) and [Processes and services](03-04_linux-services.md) (Lesson 3.4): commands, exit status, services and the journal.
- [Hardening Linux](03-06_linux-hardening.md) (Lesson 3.6): capabilities, and Ubuntu 24.04's restriction on unprivileged user namespaces.

Run the commands in your WSL2 Ubuntu terminal, as your ordinary account. Nothing in the worked examples needs `sudo` except installing four packages once:

**Linux**
```
# Install the USB tools, Apache, the MariaDB server and the MariaDB client
sudo apt install usbutils apache2 mariadb-server mariadb-client
```

Installing `apache2` and `mariadb-server` also starts both as system services. This lesson runs its own copies as your account, bound to 127.0.0.1 only, so stop and disable the system ones straight after installing:

**Linux**
```
# Stop both system services now and keep them from starting at boot
sudo systemctl disable --now apache2 mariadb
```

A few steps change the real machine as root: mounting a disk image, loading a kernel module, changing a kernel setting, renewing a DHCP lease. The lesson shows those as commands to run on your Ubuntu lab guest, after a snapshot, and doesn't claim their output. Where the same idea can be shown safely, it runs inside a private namespace instead (explained below). The outputs were captured in WSL2 Ubuntu 24.04 on December 2, 2026, whose kernel is Microsoft's WSL2 build; your devices, addresses and versions will differ.

## What you'll be able to do

- List a machine's block devices, filesystems and mounts, and check a filesystem image without mounting it.
- Read the loaded kernel modules and kernel settings, and explain how modules are loaded and settings are made permanent.
- Read and change interface, address, MAC and route settings with `ip`, and explain how name lookups use `/etc/hosts` and `/etc/resolv.conf`.
- Serve a page with Apache and query a MariaDB database with the `mariadb` client, both bound to 127.0.0.1, and read their logs.

## Devices, storage and the kernel

### The problem

Before you can say what changed on a machine, you need its normal picture: which disks it has, what's mounted where, and what the kernel has loaded. The commands are short; reading their output correctly is the skill.

### Devices in /dev

Linux shows hardware as special files in `/dev`. A **block device** stores data in blocks that can be read in any order: disks, partitions and loop devices, shown with a `b` at the start of `ls -l`. A **character device** passes a stream of bytes, such as a terminal or `/dev/null`, shown with a `c`. Where a normal file's size would be, `ls -l` shows two numbers, the major and minor device numbers, which tell the kernel which driver and which device the file stands for.

`lsblk` lists block devices as a tree of disks and partitions. Its manual says it reads them from sysfs, the kernel's `/sys` filesystem. `df -h` shows how full each mounted filesystem is, and `findmnt` lists what's mounted where, with the mount options. `lsusb` lists the USB buses and the devices on them, each with a vendor and product ID that it turns into a readable name from udev's hardware database, as its manual says. That's how you'd spot the drive from the story.

### Worked example: the machine's storage

**Linux**

```bash
# Make the lesson folder and, if that worked, move into it
mkdir -p ~/linux-system && cd ~/linux-system
# Long-list a few device files: b = block device, c = character device; major, minor where the size would be
ls -l /dev/null /dev/sda /dev/loop0
# List block devices with their size, type, filesystem and where they are mounted
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS
# Show the root filesystem's type (-T) and use, in human units (-h)
df -hT /
# Show the root mount's source device, filesystem type and options
findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS /
# List USB devices; in WSL2 there is no USB bus, so lsusb fails (2>&1 shows its message)
lsusb 2>&1; echo "lsusb exit status: $?"
```

Real output:

```text
brw-rw---- 1 root disk 7, 0 Dec  2 16:50 /dev/loop0
crw-rw-rw- 1 root root 1, 3 Dec  2 16:50 /dev/null
brw-rw---- 1 root disk 8, 0 Dec  2 16:50 /dev/sda
NAME   SIZE TYPE FSTYPE MOUNTPOINTS
sda  722.9M disk ext4   
sdb   97.4M disk ext4   /usr/src/linux-headers-6.18.58.1-microsoft-standard-WSL2
sdc      4G disk swap   [SWAP]
sdd      1T disk ext4   /mnt/wslg/distro
                        /
Filesystem     Type  Size  Used Avail Use% Mounted on
/dev/sdd       ext4 1007G   26G  931G   3% /
TARGET SOURCE   FSTYPE OPTIONS
/      /dev/sdd ext4   rw,relatime,discard,errors=remount-ro,data=ordered
lsusb exit status: 1
```

WSL2's disks are virtual disks that Windows provides; on your lab guest you'd see the guest's virtual disk with its partitions. `lsusb` printing nothing and exiting 1 is a fact about WSL2, not an error to fix: WSL2 sees USB devices only when one is attached to it from Windows with Microsoft's `usbipd` tool. On a lab guest, or on a real server, `lsusb` lists one line per device, with an `ID vendor:product` pair you can look up.

### Checking a filesystem without mounting it

`fsck` checks a filesystem and can repair it. For ext4 it runs `e2fsck`, whose manual warns that checking a mounted filesystem is not safe, and that even a read-only check of a mounted one gives results that aren't valid. Its `-n` option opens the filesystem read-only and answers "no" to every repair question, so nothing changes, and `-f` forces a check even when the filesystem says it's clean.

A filesystem doesn't have to be on a disk: it can live in an ordinary file, called a **disk image**. Investigators work on images so they never change the original. Here you make a small one, check it, and read a file from it with `debugfs`, a tool that reads ext4 directly, all without mounting:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Make a folder with one file to put in the image
mkdir -p seed && echo "Found in lab server, USB port 2" > seed/note.txt
# Make a 16 MB ext4 image in a file, labeled EVIDENCE, with seed's files copied in (-d); -q is quiet
mkfs.ext4 -q -F -L EVIDENCE -d seed disk.img 16M
# Ask file what the image is
file disk.img
# Check it read-only (-n), even though it is marked clean (-f)
e2fsck -n -f disk.img; echo "e2fsck exit status: $?"
# List the image's top folder without mounting it (-R runs one debugfs request)
debugfs -R 'ls -l /' disk.img 2>/dev/null
# Print the note from inside the image
debugfs -R 'cat /note.txt' disk.img 2>/dev/null
```

Real output:

```text
Creating regular file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=31a8e09e-b3f6-41f4-ad37-f629cecb47fc, volume name "EVIDENCE" (extents) (64bit) (large files) (huge files)
Pass 1: Checking inodes, blocks, and sizes
Pass 2: Checking directory structure
Pass 3: Checking directory connectivity
Pass 4: Checking reference counts
Pass 5: Checking group summary information
EVIDENCE: 12/4096 files (8.3% non-contiguous), 1292/4096 blocks
e2fsck exit status: 0
      2   40755 (2)      0      0    4096  2-Dec-2026 17:03 .
      2   40755 (2)      0      0    4096  2-Dec-2026 17:03 ..
     11   40700 (2)      0      0   16384  2-Dec-2026 17:03 lost+found
     12  100644 (1)   1000   1000      32  2-Dec-2026 17:03 note.txt

Found in lab server, USB port 2
```

Exit status 0 means no errors were found. The `fsck` manual defines its exit codes as a sum: 1 means errors were corrected, 4 means errors were left uncorrected, 8 is an operational error.

### Mounting, and doing it in a namespace

Mounting attaches a filesystem to a folder ([Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5)) and normally needs root. On your lab guest, after a snapshot, mounting this image would look like this; the `loop` option tells `mount` to set up a **loop device**, a block device backed by a file:

**Linux**
```
# Create the mount point
sudo mkdir -p /mnt/evidence
# Mount the image read-only, with no programs, setuid or device files
sudo mount -o loop,ro,noexec,nosuid,nodev disk.img /mnt/evidence
# Show the mount and its options
findmnt /mnt/evidence
# Unmount the image
sudo umount /mnt/evidence
```

Mount evidence read-only (`ro`), and with `noexec`, `nosuid` and `nodev`, so nothing on it can run or act as a device.

There's a way to practice mounting without root. A **namespace** gives a process its own private copy of one kind of system resource. `unshare -r -m` starts a program in a new user namespace, where your account is mapped to root, and a new mount namespace. Its manual explains the point: inside, you hold the capabilities needed to mount filesystems or configure network interfaces, but only for that namespace, so your mounts stay private to it. The kernel still refuses anything that would need real root, such as a loop device:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Write a two-line script to try running from the new mount
printf '#!/bin/sh\necho ran\n' > hello.sh && chmod 755 hello.sh
# In a private user and mount namespace: mount a 4 MB in-memory filesystem with noexec and nosuid, try to run a copied script, unmount
unshare -r -m sh -c 'mkdir -p m && mount -t tmpfs -o size=4m,noexec,nosuid tmpfs m && findmnt -o TARGET,FSTYPE,OPTIONS m && cp hello.sh m/ && (./m/hello.sh || echo "running it failed: noexec"); umount m && echo unmounted'
# A loop mount needs real root, even inside the namespace
unshare -r -m sh -c 'mkdir -p m2 && mount -o loop,ro disk.img m2' 2>&1; echo "loop mount exit status: $?"
```

Real output:

```text
TARGET                       FSTYPE OPTIONS
/home/learner/linux-system/m tmpfs  rw,nosuid,noexec,relatime,size=4096k,uid=1000,gid=1000
sh: 1: ./m/hello.sh: Permission denied
running it failed: noexec
unmounted
mount: m2: failed to setup loop device for /home/learner/linux-system/disk.img.
loop mount exit status: 32
```

`noexec` stopped the script, exactly as [Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5) described. This works in WSL2. On a stock Ubuntu 24.04 lab guest it may fail, because Ubuntu restricts unprivileged user namespaces to programs that AppArmor allows ([Hardening Linux](03-06_linux-hardening.md) (Lesson 3.6)). There, use the `sudo mount` commands above.

### Kernel modules

Most of the kernel's drivers and features come as modules. A **kernel module** is a file ending in `.ko` under `/lib/modules/` followed by the kernel release that `uname -r` prints. It can be loaded into the running kernel and removed again. Modules are powerful: a module runs inside the kernel with no limits, which is why rootkits have used them.

- `lsmod` lists the loaded modules, their size and what uses them, from `/proc/modules`.
- `modinfo NAME` prints a module's file, description, license, dependencies and signature details. It says `(builtin)` for a feature compiled into the kernel, which can't be unloaded.
- `modprobe NAME` loads a module and the modules it depends on, and `modprobe -r NAME` removes it; both need root. Its manual says `-n` (dry run) does everything except the actual load, and with `-v` it shows what it would do.

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Print the running kernel's release
uname -r
# List the first loaded modules, then count all the lines (one is the header)
lsmod | head -n 4; lsmod | wc -l
# Print chosen fields (-F) of one module: its file, description and dependencies
modinfo -F filename kvm; modinfo -F description kvm; modinfo -F depends kvm
# A feature compiled into the kernel has no file
modinfo -F filename vfat
# Dry run (-n) with details (-v): what modprobe would do to load the network block device driver, without loading it
modprobe -n -v nbd
# Confirm it is still not loaded (grep -c counts matching lines; -w matches the whole word)
lsmod | grep -c -w nbd
# Two kernel settings that matter here: can modules still be loaded (0 = yes), and is the kernel tainted (0 = no)
cat /proc/sys/kernel/modules_disabled /proc/sys/kernel/tainted
```

Real output:

```text
6.18.58.1-microsoft-standard-WSL2
Module                  Size  Used by
dummy                  16384  0
kvm_intel             368640  0
kvm                  1007616  1 kvm_intel
13
/lib/modules/6.18.58.1-microsoft-standard-WSL2/kernel/arch/x86/kvm/kvm.ko
Kernel-based Virtual Machine (KVM) Hypervisor
irqbypass
(builtin)
insmod /lib/modules/6.18.58.1-microsoft-standard-WSL2/kernel/drivers/block/nbd.ko 
0
0
0
```

In this capture `dummy` is listed because the network namespace example in the next concept had already been run on this machine. That example explains why. Your list will include it only if you've run the example too.

`nbd` stayed unloaded: the dry run only printed the `insmod` command it would have used. On the lab guest, `sudo modprobe nbd` would load it, `lsmod | grep nbd` would show it, and `sudo modprobe -r nbd` would remove it again. The two numbers at the end are worth knowing. The kernel's documentation says that setting `kernel.modules_disabled` to 1 blocks all module loading and unloading until the next reboot, and can't be set back to 0. A non-zero `kernel.tainted` means a **tainted kernel**: something has marked the kernel as no longer in its trusted state; among its documented bits, 4096 means an out-of-tree module was loaded and 8192 means an unsigned one was. A tainted kernel on a server that should only run distribution modules is worth a question.

### Kernel settings with sysctl

The kernel exposes hundreds of settings as files under `/proc/sys`. **sysctl** reads and writes them by name, with dots for the slashes: `net.ipv4.ip_forward` is `/proc/sys/net/ipv4/ip_forward`. A change with `sysctl -w` lasts until reboot. To make it permanent, you put it in a file in `/etc/sysctl.d/`; the `sysctl.d` manual says the files are read in name order and a later file wins when two set the same key.

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Read four settings: packet forwarding, address randomization, and two kernel information limits
sysctl net.ipv4.ip_forward kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict
# Count every setting this kernel offers (errors about unreadable ones hidden)
sysctl -a 2>/dev/null | wc -l
# List the files that set values at boot
ls /etc/sysctl.d/
# Try to turn forwarding on as an ordinary user (2>&1 shows the error), then read the value back
sysctl -w net.ipv4.ip_forward=1 2>&1; echo "sysctl -w exit status: $?"; sysctl net.ipv4.ip_forward
```

Real output:

```text
net.ipv4.ip_forward = 0
kernel.randomize_va_space = 2
kernel.kptr_restrict = 1
kernel.dmesg_restrict = 0
1204
10-bufferbloat.conf
10-console-messages.conf
10-ipv6-privacy.conf
10-kernel-hardening.conf
10-magic-sysrq.conf
10-map-count.conf
10-network-security.conf
10-ptrace.conf
10-zeropage.conf
99-sysctl.conf
README.sysctl
sysctl: permission denied on key "net.ipv4.ip_forward", ignoring
net.ipv4.ip_forward = 1
sysctl -w exit status: 0
net.ipv4.ip_forward = 0
```

Read the last lines closely. As an ordinary user, `sysctl -w` printed the new value, printed "permission denied ... ignoring", and still exited 0, and the value didn't change. So never trust the exit status or the echo: read the value back. The kernel documentation gives the meanings: `randomize_va_space = 2` turns on full address randomization including the heap, and `kptr_restrict = 1` hides kernel addresses from users without the right capability. On a server that isn't a router, `ip_forward` should be 0; an attacker who turns it on can route traffic through the machine. On the lab guest the change would be `sudo sysctl -w net.ipv4.ip_forward=0`, made permanent with a line in a file such as `/etc/sysctl.d/90-local.conf`.

### Check your understanding

1. `ls -l` shows `brw-rw---- 1 root disk 8, 16 ... /dev/sdb`. What kind of file is it, and what do `8, 16` mean?
2. A colleague runs `e2fsck -y` on the server's mounted root filesystem "to be safe". What does the manual say about that?
3. A script runs `sysctl -w net.ipv4.ip_forward=0` and checks that the exit status is 0. Why isn't that enough, and what should it check instead?

## Network settings from the shell

### The problem

A machine's network identity is a few settings: which interfaces it has, their hardware (MAC) and IP addresses, its routes, and how it turns names into addresses. All of them can be read by any user and changed by root in seconds, and an attacker who changes one can intercept traffic or hide. Module 4 explains addresses and routing in depth; here you learn to read and change the settings themselves.

### Reading the current state with ip

`ip` replaces the older `ifconfig` and `route` commands. `-br` gives one brief line per item:

- `ip -br link` lists interfaces with their state and MAC address.
- `ip -br addr` lists their IP addresses, in address/prefix form.
- `ip route` shows the routing table. The `default via` line names the gateway that traffic for anywhere else goes to.

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# One line per interface: name, state, MAC address
ip -br link
# One line per interface: name, state, IP addresses
ip -br addr
# The routing table
ip route
```

Real output:

```text
lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP> 
eth0             UP             00:15:5d:7d:da:ab <BROADCAST,MULTICAST,UP,LOWER_UP> 
dummy0           DOWN           86:e5:52:c0:49:78 <BROADCAST,NOARP> 
lo               UNKNOWN        127.0.0.1/8 10.255.255.254/32 ::1/128 
eth0             UP             172.24.27.254/20 fe80::215:5dff:fe7d:daab/64 
dummy0           DOWN           
default via 172.24.16.1 dev eth0 proto kernel onlink 
172.24.16.0/20 dev eth0 proto kernel scope link src 172.24.27.254 
```

In WSL2, `eth0` is a virtual interface that Windows connects to its own network, and `lo` is the loopback interface that only the machine itself can reach.

### Names: /etc/hosts and /etc/resolv.conf

When a program looks up a name, the C library asks the **Name Service Switch**, configured in `/etc/nsswitch.conf`. Its `hosts:` line gives the order, usually `files dns`: check `/etc/hosts` first, then ask DNS. `/etc/hosts` is a plain table of addresses and names, and its manual calls it a static lookup table. `/etc/resolv.conf` lists the `nameserver` addresses to ask; its manual says up to three are used, in the order listed. `getent hosts NAME` looks a name up the same way programs do, so it shows what `/etc/hosts` overrides.

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# The order of sources for host names
grep '^hosts:' /etc/nsswitch.conf
# The static table (comment lines removed)
grep -v '^#' /etc/hosts
# Which DNS servers to ask, and whether the file is a link to somewhere else
grep -v '^#' /etc/resolv.conf; ls -l /etc/resolv.conf
# Look up a name the way programs do
getent hosts localhost
```

Real output:

```text
hosts:          files dns
127.0.0.1	localhost
127.0.1.1	LAB-PC.localdomain	LAB-PC

::1     ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff00::0 ip6-mcastprefix
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
nameserver 10.255.255.254
lrwxrwxrwx 1 root root 20 Dec  2 17:03 /etc/resolv.conf -> /mnt/wsl/resolv.conf
::1             localhost
```

WSL2 writes both `/etc/hosts` and `/etc/resolv.conf` itself (the comments you removed say so, and `/etc/resolv.conf` is a link into `/mnt/wsl`). On Ubuntu Server and Desktop, `/etc/resolv.conf` is usually a link to a file that systemd-resolved manages. Either way, a change you make by hand may be overwritten. For a defender, `/etc/hosts` is the one to watch: one added line such as `203.0.113.66 portal.northstar.lab` silently sends that name to another machine, before DNS is asked, for every program that looks names up through the C library. A program that asks DNS itself, such as `dig`, ignores the file.

![Name lookup order on Linux: a program asks the Name Service Switch, whose hosts line says files then dns, so /etc/hosts answers first and the servers in /etc/resolv.conf are asked only when the name isn't there](assets/03-08-name-lookup-order.svg)

### Worked example: changing settings in a namespace

Changing a real interface can cut you off, especially over SSH. A network namespace gives you a private network stack to practice on: its own interfaces, addresses, routes and network settings. `unshare -r -n` starts one, with your account mapped to root inside it. Here you add a **dummy interface** (a virtual interface that goes nowhere), give it a chosen MAC and IP address, bring it up, and change a network setting that's per-namespace:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Everything inside the quotes runs in a new user and network namespace (-r -n), with its own interfaces, addresses and routes
unshare -r -n sh -c '
# The new namespace starts with only a loopback interface, down
ip -br link
# Add a dummy interface and show the random MAC it got
ip link add dummy0 type dummy && ip -br link show dummy0
# Change its MAC address, add an IP address, and bring it up
ip link set dummy0 address 02:00:5e:10:00:01 && ip addr add 192.0.2.10/24 dev dummy0 && ip link set dummy0 up
# Show the new MAC and address, and the route the kernel added for that network
ip -br link show dummy0; ip -br addr show dummy0; ip route
# Forwarding is a per-namespace setting, so it can be changed here
sysctl -w net.ipv4.ip_forward=1 && sysctl net.ipv4.ip_forward
'
# Back outside: count the real machine's lines holding 192.0.2.10 (none)
ip -br addr | grep -c 192.0.2.10; echo "address check done"
# But the dummy driver the interface needed is now loaded in the one kernel the whole machine shares
lsmod | grep -w '^dummy'
```

Real output:

```text
lo               DOWN           00:00:00:00:00:00 <LOOPBACK> 
dummy0           DOWN           e6:05:e2:a7:34:4b <BROADCAST,NOARP> 
dummy0           UNKNOWN        02:00:5e:10:00:01 <BROADCAST,NOARP,UP,LOWER_UP> 
dummy0           UNKNOWN        192.0.2.10/24 fe80::5eff:fe10:1/64 
192.0.2.0/24 dev dummy0 proto kernel scope link src 192.0.2.10 
net.ipv4.ip_forward = 1
net.ipv4.ip_forward = 1
0
address check done
dummy                  16384  0
```

The address, MAC and route stayed inside the namespace. The last line shows the one thing that didn't: to create a dummy interface the kernel needed the `dummy` driver, and if it wasn't loaded the kernel loaded it by itself. There's one kernel for every namespace, so that module is now loaded for the whole machine, which is why a defender's `lsmod` can list modules nobody loaded by hand. Changing a MAC address is one command, which is why a MAC address proves little about which device is really on a network. Module 4 explains MAC addresses and what switches do with them. On a real interface it looks the same, with `sudo`, and the interface usually has to be down first: `sudo ip link set eth0 down`, `sudo ip link set eth0 address ...`, `sudo ip link set eth0 up`. Such a change lasts until reboot; the permanent settings live in the network manager's configuration.

### Renewing a DHCP lease, and wireless

Most machines get their address from a DHCP server (Module 5 covers DHCP) and renew it from time to time. To force a renewal on your lab guest, use the tool that manages the interface: on a system run by systemd-networkd, `sudo networkctl renew eth0` (its manual: "renew dynamic configurations e.g. addresses received from DHCP server"); where `dhcpcd` runs, `sudo dhcpcd -N eth0`. NetworkManager, used on Ubuntu Desktop, has no renew command in its `nmcli` manual; deactivating and activating the connection, `nmcli connection down NAME` then `nmcli connection up NAME`, brings it up from scratch. WSL2's `eth0` is managed by Windows, so none of these apply there. Wireless cards are listed and configured with `iw` ("show / manipulate wireless devices", its manual says); WSL2 has no wireless interface, and [Wireless security](../06_Network_defenses/06-04_wireless-security.md) (Lesson 6.4) reads Wi-Fi frames from a capture instead.

### Check your understanding

4. `ip -br link` shows the server's `eth0` with a MAC address different from the one in the asset register. Name two explanations, one innocent and one not.
5. `getent hosts portal.northstar.lab` returns 203.0.113.66, but DNS returns the portal's real address. Where do you look first, and why does that file win?
6. Why practice interface changes in a network namespace rather than on the real `eth0`?

## Serving a page with Apache and querying MariaDB

### The problem

Many Linux servers exist to run one or two services, and two of the most common are a web server and a database. You need to start one, put content or data in it, reach it, and read its logs, and you need to know the settings that decide who else can reach it.

### Apache in brief

The **Apache HTTP Server**, packaged as `apache2` on Ubuntu, serves files from a **document root** over HTTP. Ubuntu's server documentation describes its layout under `/etc/apache2/`: `apache2.conf` for global settings, `ports.conf` for the addresses and ports it listens on, and `sites-available/` and `mods-available/` with links in `sites-enabled/` and `mods-enabled/` for the sites and modules that are switched on. Changes take effect when Apache is started or restarted. On a system install, the default site in `sites-available/000-default.conf` serves `/var/www/html` on port 80, and its logs go to `/var/log/apache2/access.log` and `error.log` (the folder comes from `APACHE_LOG_DIR` in `/etc/apache2/envvars`). The `apache2` manual says that file sets environment variables the default configuration needs, so the system copy is started through `systemctl` or `apache2ctl`, not by running `apache2` directly.

### Worked example: a page and a database on 127.0.0.1

To run Apache as your own account without touching the system's copy, you give it a small configuration of its own with `-f`. The key line is `Listen 127.0.0.1:8721`: it listens only on the loopback address, so no other machine can reach it.

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Make the web folders and write the home page
mkdir -p web/site && echo '<h1>Northstar lab server</h1>' > web/site/index.html
# Write a minimal configuration: 127.0.0.1 only, four modules, the site folder, and an access log (the shell fills in $PWD)
cat > web/httpd.conf <<EOF
ServerRoot "$PWD/web"
ServerName localhost
Listen 127.0.0.1:8721
PidFile "$PWD/web/httpd.pid"
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule dir_module /usr/lib/apache2/modules/mod_dir.so
LoadModule mime_module /usr/lib/apache2/modules/mod_mime.so
TypesConfig /etc/mime.types
DocumentRoot "$PWD/web/site"
<Directory "$PWD/web/site">
    Require all granted
</Directory>
DirectoryIndex index.html
ErrorLog "$PWD/web/error.log"
LogFormat "%h %l %u %t \"%r\" %>s %b" common
CustomLog "$PWD/web/access.log" common
EOF
# Check the configuration's syntax (-t) without starting anything; it reports on stderr, so 2>&1 shows it
/usr/sbin/apache2 -f "$PWD/web/httpd.conf" -t 2>&1
```

Real output:

```text
Syntax OK
```

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Start Apache with this configuration (-k start); it runs in the background as your account
/usr/sbin/apache2 -f "$PWD/web/httpd.conf" -k start
# Give it a second, then show the listening socket for port 8721
sleep 1; ss -ltn | grep ':8721'
# Ask for the home page: -i shows the response headers, head keeps the first 4 lines; then the page itself
curl -s -i http://127.0.0.1:8721/ | head -n 4; curl -s http://127.0.0.1:8721/
# Ask for a page that doesn't exist and print only the status code
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8721/missing
# Read the access log: one line per request
cat web/access.log
# Stop Apache (-k stop), then count the sockets still listening on 8721
/usr/sbin/apache2 -f "$PWD/web/httpd.conf" -k stop; sleep 1; echo "listening on 8721 after stop: $(ss -ltn | grep -c ':8721')"
```

Real output:

```text
LISTEN 0      511         127.0.0.1:8721      0.0.0.0:*          
HTTP/1.1 200 OK
Date: Thu, 03 Dec 2026 00:03:35 GMT
Server: Apache/2.4.58 (Ubuntu)
Last-Modified: Thu, 03 Dec 2026 00:03:34 GMT
<h1>Northstar lab server</h1>
404
127.0.0.1 - - [02/Dec/2026:17:03:35 -0700] "GET / HTTP/1.1" 200 30
127.0.0.1 - - [02/Dec/2026:17:03:35 -0700] "GET / HTTP/1.1" 200 30
127.0.0.1 - - [02/Dec/2026:17:03:35 -0700] "GET /missing HTTP/1.1" 404 196
listening on 8721 after stop: 0
```

### MariaDB and its client

**MariaDB** is a relational database server, a fork of MySQL that Ubuntu packages as `mariadb-server`. You talk to it with the `mariadb` client. Its documentation lists the connection options: `-u` user, `-p` password, `-h` host, `-P` port, `-S` socket, and `-e` to run one statement and quit. It warns that a password given on the command line "should be considered insecure", because other users can see a running program's command line, and recommends an **option file** instead, with the settings under a `[client]` heading. It also points out that `localhost` and `127.0.0.1` aren't the same to the client: `localhost` uses a Unix socket file, and `127.0.0.1` uses TCP. Ubuntu's packaged server reads `/etc/mysql/mariadb.conf.d/50-server.cnf`, which sets `bind-address = 127.0.0.1`, so a fresh system install listens only on the machine itself.

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Create a private data folder with the system tables in it, as your account, without the test database (and its anonymous accounts)
mkdir -p db && mariadb-install-db --no-defaults --datadir="$PWD/db/data" --auth-root-authentication-method=socket --skip-test-db > db/install.txt 2>&1; echo "install exit status: $?"
# Start the server in the background as your account: data and socket file here, TCP only on 127.0.0.1 port 3317
mariadbd --no-defaults --datadir="$PWD/db/data" --socket="$PWD/db/mysqld.sock" --port=3317 --bind-address=127.0.0.1 --pid-file="$PWD/db/mysqld.pid" --log-error="$PWD/db/error.log" &
# Wait for the socket file to appear (at most 30 seconds)
for i in $(seq 30); do [ -S db/mysqld.sock ] && break; sleep 1; done
# Show the listening TCP socket
ss -ltn | grep ':3317'
# Connect over the socket file (-S) as yourself and ask which account you are
mariadb --no-defaults -S db/mysqld.sock -e "SELECT CURRENT_USER();"
# Create a database and a table, add three login records, and count the failed ones by account and source
mariadb --no-defaults -S db/mysqld.sock -e "CREATE DATABASE portal; CREATE TABLE portal.logins (id INT PRIMARY KEY AUTO_INCREMENT, account VARCHAR(32), source VARCHAR(45), ok BOOLEAN); INSERT INTO portal.logins (account, source, ok) VALUES ('dana', '10.0.5.21', 1), ('admin', '203.0.113.45', 0), ('admin', '203.0.113.45', 0); SELECT account, source, COUNT(*) AS failures FROM portal.logins WHERE ok = 0 GROUP BY account, source;"
# List every account and the host it may connect from
mariadb --no-defaults -S db/mysqld.sock -e "SELECT user, host FROM mysql.global_priv ORDER BY user, host;"
# Show how root signs in: -N drops the column heading, -B prints plain text
mariadb --no-defaults -S db/mysqld.sock -N -B -e "SHOW CREATE USER 'root'@'localhost';"
# Stop the server, wait for it to exit, and say so
mariadb-admin --no-defaults -S db/mysqld.sock shutdown; wait; echo "server stopped"
```

Real output:

```text
install exit status: 0
LISTEN 0      80          127.0.0.1:3317      0.0.0.0:*          
CURRENT_USER()
learner@localhost
account	source	failures
admin	203.0.113.45	2
user	host
learner	localhost
mariadb.sys	localhost
root	localhost
CREATE USER `root`@`localhost` IDENTIFIED VIA mysql_native_password USING 'invalid' OR unix_socket
server stopped
```

You connected as `learner@localhost` with no password at all. `mariadb-install-db` made an account named after the system user that ran it, and `SHOW CREATE USER` shows how root's account signs in: `mysql_native_password USING 'invalid' OR unix_socket`. No password can match `invalid`, so the only way in is **unix_socket**, an authentication plugin that, as MariaDB's documentation puts it, authenticates the connecting user "as the MariaDB account that has the same user name" as their operating-system account, over the socket file. Notice what the account list doesn't contain. When this lesson was prepared, the same command without `--skip-test-db` also created two accounts with an empty user name, anonymous accounts. `mariadb-secure-installation`, which comes with the server, says that by default a MariaDB installation has an anonymous user that allows anyone to log in, and offers to remove it, along with remote root logins and the test database. An empty user name in the account list is a finding.

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Start the server in the background as your account: data and socket file here, TCP only on 127.0.0.1 port 3317
mariadbd --no-defaults --datadir="$PWD/db/data" --socket="$PWD/db/mysqld.sock" --port=3317 --bind-address=127.0.0.1 --pid-file="$PWD/db/mysqld.pid" --log-error="$PWD/db/error.log" &
# Wait for the socket file to appear (at most 30 seconds)
for i in $(seq 30); do [ -S db/mysqld.sock ] && break; sleep 1; done
# Make a reporting account that may connect only from 127.0.0.1 with a password, and may only read portal
mariadb --no-defaults -S db/mysqld.sock -e "CREATE USER 'report'@'127.0.0.1' IDENTIFIED BY 'Lab-only-2026'; GRANT SELECT ON portal.* TO 'report'@'127.0.0.1'; SHOW GRANTS FOR 'report'@'127.0.0.1';"
# Write report's connection settings to an option file only you can read (umask 077 makes it mode 600)
(umask 077 && printf '[client]\nuser=report\npassword=Lab-only-2026\nhost=127.0.0.1\nport=3317\n' > report.cnf) && ls -l report.cnf
# Connect over TCP as report (--defaults-file must come first) and read, in tab-separated batch format (-B)
mariadb --defaults-file=report.cnf -B -e "SELECT CURRENT_USER(); SELECT COUNT(*) AS logins FROM portal.logins;"
# Try to write as report; the grant doesn't allow it (2>&1 shows the error)
mariadb --defaults-file=report.cnf -e "INSERT INTO portal.logins (account) VALUES ('x');" 2>&1; echo "insert exit status: $?"
# Stop the server, wait for it to exit, and say so
mariadb-admin --no-defaults -S db/mysqld.sock shutdown; wait; echo "server stopped"
```

Real output:

```text
Grants for report@127.0.0.1
GRANT USAGE ON *.* TO `report`@`127.0.0.1` IDENTIFIED BY PASSWORD '*5A5F4CADF0E8C7029A82AB450CE62B62D2808399'
GRANT SELECT ON `portal`.* TO `report`@`127.0.0.1`
-rw------- 1 learner learner 69 Dec  2 17:03 report.cnf
CURRENT_USER()
report@127.0.0.1
logins
3
--------------
INSERT INTO portal.logins (account) VALUES ('x')
--------------

ERROR 1142 (42000) at line 1: INSERT command denied to user 'report'@'localhost' for table `portal`.`logins`
insert exit status: 1
server stopped
```

`SHOW GRANTS` lists two lines: `USAGE`, which means only the right to connect, with the password stored as a hash, and `SELECT` on `portal`. Over TCP the server matched the account `report@127.0.0.1`, and the `INSERT` was refused with error 1142; the message names the connection's host as `localhost`, the name the server gives 127.0.0.1. The password never appeared on a command line.

### What a defender checks

- **Who can connect.** `ss -ltn` lists listening TCP sockets ([Hardening Linux](03-06_linux-hardening.md) (Lesson 3.6)). A local address of `127.0.0.1` can be reached only from the machine itself; `0.0.0.0` or `*` means every interface. Apache's `Listen` and MariaDB's `bind-address` decide which. 
- **Which accounts exist.** `SELECT user, host, plugin FROM mysql.user;` lists database accounts, where each can connect from, and how it authenticates. An account with host `%` can connect from anywhere.
- **What each account may do.** `SHOW GRANTS FOR 'name'@'host';` lists privileges. A reporting account needs `SELECT` on one database, not `ALL PRIVILEGES` on everything.
- **What happened.** Apache's access log records every request, with the client address, time, request line and status code; its error log records failures. On a system install they're in `/var/log/apache2/`.

### Check your understanding

7. Apache's config says `Listen 8721` instead of `Listen 127.0.0.1:8721`. What changes, and how would you confirm it with one command?
8. Why does the lesson put the reporting account's password in an option file with mode 600 instead of typing `-p` and the password on the command line?
9. The `report` account tries `INSERT` and gets `ERROR 1142`. Is that a problem to fix?

## Common mistakes

**Running `fsck` on a mounted filesystem.** The `e2fsck` manual says it isn't safe, and even a read-only check of a mounted filesystem gives invalid results. Unmount first, or check an image.

**Trusting `sysctl -w`'s exit status.** As an ordinary user it prints the new value, prints an error and exits 0. Read the value back, and make permanent changes in `/etc/sysctl.d/`.

**Changing a real interface over SSH.** A wrong address or MAC, or an interface taken down, cuts your own connection. Practice in a namespace, use the lab guest's console, and take a snapshot first.

**Editing `/etc/resolv.conf` by hand.** On WSL2 and on systemd-resolved systems it's generated, so the change disappears. Change the setting in the tool that writes it.

**Binding a lab service to every interface.** A test Apache or MariaDB on `0.0.0.0` is reachable by every machine on the network. Bind to 127.0.0.1 and check with `ss -ltn`.

## Try it

This exercise takes about 45 minutes. Use your WSL2 terminal after the worked examples, as your ordinary account. Parts 1 to 4 need no `sudo`. Part 5 is for the lab guest only and changes the machine, so take a snapshot first. Keep a notes file open.

**Part 1: Read your own storage picture.**

Purpose: practice reading mounts and their options.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# List every mount as a flat list (-l) with no heading (-n), keep the lines whose options include noexec, and print where and what type
findmnt -l -n -o TARGET,FSTYPE,OPTIONS | grep -w noexec | awk '{print $1, $2}'
# Show how full the filesystems of the root and Windows C: drive are
df -h / /mnt/c
```

Expected: a short list of mounts carrying `noexec`, then two lines from `df`. Write which of the noexec mounts you'd expect, given [Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5), and the free space on each filesystem.

If it differs: on a lab guest there's no `/mnt/c`; `df` reports that and still prints the root line.

**Part 2: Kernel state in four numbers.**

Purpose: build the short kernel check a defender runs first.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# The three largest loaded modules: sort by the size column (-k2), numbers (-n), largest first (-r)
lsmod | tail -n +2 | sort -k2 -n -r | head -n 3
# Four settings: taint, module loading, forwarding, address randomization
sysctl kernel.tainted kernel.modules_disabled net.ipv4.ip_forward kernel.randomize_va_space
```

Expected: three module lines, then four `name = value` lines. For each value, write one line saying whether it's what you'd want on a server that isn't a router.

If it differs: a non-zero `kernel.tainted` is a finding to explain, not an error; look its bits up in the kernel documentation listed in the sources.

**Part 3: One line in a hosts file.**

Purpose: see how a single hosts entry overrides DNS, without changing your real `/etc/hosts`.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Make a copy of the hosts file with one extra line
cp /etc/hosts hosts.test && echo '203.0.113.66 portal.northstar.lab' >> hosts.test
# Before: the name doesn't resolve (getent exits 2 when it finds nothing)
getent hosts portal.northstar.lab; echo "before: exit status $?"
# In a private mount namespace, put the copy over /etc/hosts (a bind mount) and look the name up
unshare -r -m sh -c 'mount --bind hosts.test /etc/hosts && getent hosts portal.northstar.lab'
# After: outside the namespace, nothing changed
getent hosts portal.northstar.lab; echo "after: exit status $?"
```

Expected: no answer and exit status 2, then `203.0.113.66 portal.northstar.lab` from inside the namespace, then no answer again. Write one sentence on why a defender keeps a hash of `/etc/hosts`.

If it differs: on a stock Ubuntu 24.04 lab guest, `unshare` may be refused ([Hardening Linux](03-06_linux-hardening.md) (Lesson 3.6)); do this part in WSL2.

**Part 4: Read the services' traces.**

Purpose: turn the Apache log and the database into answers.

Do:

**Linux**

```bash
# Go to the lesson folder
cd ~/linux-system
# Count the requests in the access log by status code (field 9)
awk '{print $9}' web/access.log | sort | uniq -c
# Start the server in the background as your account: data and socket file here, TCP only on 127.0.0.1 port 3317
mariadbd --no-defaults --datadir="$PWD/db/data" --socket="$PWD/db/mysqld.sock" --port=3317 --bind-address=127.0.0.1 --pid-file="$PWD/db/mysqld.pid" --log-error="$PWD/db/error.log" &
# Wait for the socket file to appear (at most 30 seconds)
for i in $(seq 30); do [ -S db/mysqld.sock ] && break; sleep 1; done
# Which sources had failed logins, and how many, as the read-only account
mariadb --defaults-file=report.cnf -B -N -e "SELECT source, COUNT(*) FROM portal.logins WHERE ok = 0 GROUP BY source;"
# Stop the server, wait for it to exit, and say so
mariadb-admin --no-defaults -S db/mysqld.sock shutdown; wait; echo "server stopped"
```

Expected: one line per status code with its count, then the database's failed-login sources with counts, then `server stopped`. Write which source you'd look into first and why.

If it differs: `Access denied` for `report` means `report.cnf` doesn't match the account; check the file. A missing socket means the server didn't start; read `db/error.log`.

**Part 5: The root-only steps (lab guest only).**

Purpose: do the steps this lesson couldn't run in WSL2, on a machine you can roll back.

Do: take a snapshot of your Ubuntu lab guest first. Copy `disk.img` to the guest (or make one there with the same `mkfs.ext4` command), then run:

**Linux**
```
# Create the mount point, then mount the image read-only with no programs, setuid or device files
sudo mkdir -p /mnt/evidence && sudo mount -o loop,ro,noexec,nosuid,nodev disk.img /mnt/evidence
# Show the mount and its options, then read a file from it
findmnt /mnt/evidence; cat /mnt/evidence/note.txt
# Unmount the image
sudo umount /mnt/evidence
# Load the dummy network module and show that it's loaded
sudo modprobe dummy && lsmod | grep dummy
# Unload the dummy module and count the lines that still name it
sudo modprobe -r dummy && lsmod | grep -c dummy
# Show whether this machine forwards packets
sysctl net.ipv4.ip_forward
```

Expected: `findmnt` shows a loop device mounted read-only with your options, the note prints, `dummy` appears in `lsmod` after loading and the final count is `0` after removing it, and forwarding reads `0`. Record each result.

If it differs: `modprobe: FATAL: Module dummy not found` means the guest's kernel doesn't ship that module; try `modinfo dummy` and note it. Restore the snapshot when you're done if anything else changed.

## Summary

- Block devices (`b`) hold filesystems and character devices (`c`) pass streams; `lsblk`, `df -h`, `findmnt` and `lsusb` describe a machine's storage and USB devices.
- Check filesystems with `e2fsck -n` on an image or an unmounted device, never on a mounted one; `debugfs` reads ext4 without mounting.
- Mounting needs root; `unshare -r -m` and `unshare -r -n` give a private mount or network namespace to practice in without changing the machine.
- `lsmod`, `modinfo` and `modprobe -n -v` read modules safely; `kernel.modules_disabled` and `kernel.tainted` show whether modules can still load and whether the kernel left its trusted state.
- `sysctl` reads and writes kernel settings; read the value back after a change, and make it permanent in `/etc/sysctl.d/`.
- `ip` reads and changes interfaces, MAC and IP addresses and routes; `/etc/nsswitch.conf` decides that `/etc/hosts` is checked before the DNS servers in `/etc/resolv.conf`.
- Apache serves a document root and logs each request; MariaDB accounts are a name plus the host they may connect from, with grants that should be as small as the job.
- Bind lab services to 127.0.0.1, keep database passwords in an option file, and confirm what's listening with `ss -ltn`.

### Key terms

- **Block device:** A device file for storage that is read and written in blocks, such as a disk, a partition or a loop device.
- **Character device:** A device file that passes a stream of bytes, such as a terminal or `/dev/null`.
- **Disk image:** A file that holds a complete filesystem, used so the original storage is never changed.
- **Loop device:** A block device backed by a file, which lets a disk image be mounted.
- **Namespace:** A kernel feature that gives a process its own private copy of one kind of system resource, such as mounts or the network stack.
- **Kernel module:** A piece of kernel code in a `.ko` file that can be loaded into and removed from the running kernel.
- **Tainted kernel:** A kernel that has flagged itself as no longer in its trusted state, for example after an unsigned or out-of-tree module was loaded.
- **sysctl:** The command, and the interface under `/proc/sys`, for reading and changing kernel settings at run time.
- **Dummy interface:** A virtual network interface that sends packets nowhere, used for testing.
- **Name Service Switch:** The C library's system, configured in `/etc/nsswitch.conf`, that decides which sources answer name lookups and in what order.
- **Apache HTTP Server:** A widely used web server, packaged on Ubuntu as `apache2`.
- **Document root:** The folder a web server serves files from.
- **MariaDB:** A relational database server forked from MySQL.
- **Option file:** A file of settings that MariaDB and MySQL programs read, such as connection details under a `[client]` heading.

## Check your answers

1. **A block device.** The `b` says so. `8, 16` are the major and minor device numbers: 8 picks the driver and 16 the device it handles.
2. **That it isn't safe.** The `e2fsck` manual says checking a mounted filesystem is not safe, and that even the read-only `-n` check gives invalid results on a mounted one. Unmount it, or check from a rescue system or an image.
3. **Because `sysctl -w` can fail and still exit 0.** As shown in the lesson, it printed the value and an error and exited 0. Read the value back with `sysctl net.ipv4.ip_forward` (or `cat /proc/sys/net/ipv4/ip_forward`) and compare it.
4. **There is one of each.** Innocent: the network card was replaced, or the virtual machine was rebuilt and got a new MAC. Not innocent: someone changed it with `ip link set ... address` to impersonate another device or get around a MAC-based rule. Check the change records and the journal for the time of the change.
5. **`/etc/hosts`.** `/etc/nsswitch.conf` says `hosts: files dns`, so the static file is checked before DNS, and a line there overrides DNS for every program that looks names up through the C library.
6. **Because a mistake there can't cut you off or change the real network.** The namespace has its own interfaces, addresses, routes and settings, and disappears when the command ends.
7. **It listens on every interface, so other machines can reach it.** `ss -ltn` would show `*:8721` (or `0.0.0.0:8721`) instead of `127.0.0.1:8721`.
8. **Because a command line can be seen by other users** while the program runs, and it ends up in your shell history. An option file readable only by you (mode 600) keeps the password out of both.
9. **No, it's the grant working.** `report` has only `SELECT` on `portal`, so an `INSERT` is denied. That's least privilege doing its job.

**Try it answers.**

1. In this WSL2 run eleven mounts carried `noexec`: the kernel's own filesystems (`/sys`, `/proc`, `/sys/fs/cgroup`, `/sys/kernel/tracing`, `/sys/kernel/debug`, `/sys/kernel/config`, `/sys/fs/fuse/connections`, `/dev/mqueue`), `/dev/pts`, and the tmpfs mounts `/run/lock` and `/run/user`. What's missing is the useful part: `/tmp` isn't a separate mount here, so it has the root filesystem's options, and `/dev/shm` has no `noexec` either, so a file dropped in either can be run. On a server, [Files and filesystems](../02_How_computers_work/02-05_filesystems.md) (Lesson 2.5)'s advice makes both a finding. Free space varies; this run showed 930G free on the root filesystem and 329G on C:.
2. In this WSL2 run the three largest modules were `kvm`, `kvm_intel` and `bridge`, and the four values were `kernel.tainted = 0` (good: untainted), `kernel.modules_disabled = 0` (normal on a general server; a locked-down appliance might set it to 1 after boot), `net.ipv4.ip_forward = 0` (right for a server that isn't a router) and `kernel.randomize_va_space = 2` (full randomization, the value you want).
3. `getent` finds nothing outside and exits 2, both before and after; inside the namespace it prints `203.0.113.66    portal.northstar.lab`. A defender keeps a hash of `/etc/hosts` because one added line redirects a name for every program that looks names up through the C library, and a changed hash is a cheap, certain signal.
4. After the worked examples the access log holds two `200` lines and one `404` line, so `uniq -c` prints `2 200` and `1 404`. The database answer is `203.0.113.45` with 2 failures. That source is the one to look into: repeated failures against `admin`, an account name attackers guess, from an address outside the lab network.
5. There's no captured output for this part, because it changes the machine as root. Check yourself against Expected: a loop device (such as `/dev/loop0`) on `/mnt/evidence` with `ro`, `nosuid`, `nodev` and `noexec` among the options, the note's text, `dummy` (or your substitute module) listed after loading and gone after removing, and forwarding at `0`.

## Sources and further reading

Sources and facts checked as of December 2, 2026. Versions, defaults and dates change; recheck anything time-sensitive before relying on it.

- Ubuntu 24.04 manual pages: [lsblk(8)](https://manpages.ubuntu.com/manpages/noble/man8/lsblk.8.html), [findmnt(8)](https://manpages.ubuntu.com/manpages/noble/man8/findmnt.8.html), [mount(8)](https://manpages.ubuntu.com/manpages/noble/man8/mount.8.html) (loop devices), [fsck(8)](https://manpages.ubuntu.com/manpages/noble/man8/fsck.8.html) (exit codes), [e2fsck(8)](https://manpages.ubuntu.com/manpages/noble/man8/e2fsck.8.html), [mke2fs(8)](https://manpages.ubuntu.com/manpages/noble/man8/mke2fs.8.html) (`-d`, `-L`), [debugfs(8)](https://manpages.ubuntu.com/manpages/noble/man8/debugfs.8.html), [lsusb(8)](https://manpages.ubuntu.com/manpages/noble/man8/lsusb.8.html).
- Ubuntu 24.04 manual pages: [unshare(1)](https://manpages.ubuntu.com/manpages/noble/man1/unshare.1.html) (`-r`, `-m`, `-n`) and [user_namespaces(7)](https://manpages.ubuntu.com/manpages/noble/man7/user_namespaces.7.html).
- Ubuntu 24.04 manual pages: [lsmod(8)](https://manpages.ubuntu.com/manpages/noble/man8/lsmod.8.html), [modinfo(8)](https://manpages.ubuntu.com/manpages/noble/man8/modinfo.8.html), [modprobe(8)](https://manpages.ubuntu.com/manpages/noble/man8/modprobe.8.html) (`-n`, `-r`), [sysctl(8)](https://manpages.ubuntu.com/manpages/noble/man8/sysctl.8.html), [sysctl.d(5)](https://manpages.ubuntu.com/manpages/noble/man5/sysctl.d.5.html), [uname(1)](https://manpages.ubuntu.com/manpages/noble/man1/uname.1.html).
- Linux kernel documentation, [Documentation for /proc/sys/kernel/](https://docs.kernel.org/admin-guide/sysctl/kernel.html) (modules_disabled, tainted, kptr_restrict, dmesg_restrict, randomize_va_space), accessed December 2, 2026.
- Ubuntu 24.04 manual pages: [ip-link(8)](https://manpages.ubuntu.com/manpages/noble/man8/ip-link.8.html), [ip-address(8)](https://manpages.ubuntu.com/manpages/noble/man8/ip-address.8.html), [ip-route(8)](https://manpages.ubuntu.com/manpages/noble/man8/ip-route.8.html), [hosts(5)](https://manpages.ubuntu.com/manpages/noble/man5/hosts.5.html), [resolv.conf(5)](https://manpages.ubuntu.com/manpages/noble/man5/resolv.conf.5.html), [nsswitch.conf(5)](https://manpages.ubuntu.com/manpages/noble/man5/nsswitch.conf.5.html), [getent(1)](https://manpages.ubuntu.com/manpages/noble/man1/getent.1.html), [networkctl(1)](https://manpages.ubuntu.com/manpages/noble/man1/networkctl.1.html), [dhcpcd(8)](https://manpages.ubuntu.com/manpages/noble/man8/dhcpcd.8.html), [nmcli(1)](https://manpages.ubuntu.com/manpages/noble/man1/nmcli.1.html) and [iw(8)](https://manpages.ubuntu.com/manpages/noble/man8/iw.8.html), the last two accessed December 2, 2026.
- Ubuntu Server documentation, [Install Apache2](https://ubuntu.com/server/docs/how-to/web-services/install-apache2/) (configuration layout), accessed December 2, 2026.
- Ubuntu 24.04 manual page apache2(8) (`-f`, `-k`, `-t`, and why the Debian configuration is started through `apache2ctl`), and Ubuntu's installed `/etc/apache2/sites-available/000-default.conf`, `/etc/apache2/envvars` and `/etc/apache2/apache2.conf` (default document root, log folder and log formats), read on December 2, 2026 from Apache 2.4.58-1ubuntu8.20.
- MariaDB documentation, [mariadb Command-Line Client](https://mariadb.com/docs/server/clients-and-utilities/mariadb-client/mariadb-command-line-client) (connection options, option files, localhost and 127.0.0.1), accessed December 2, 2026.
- MariaDB 10.11.14 as packaged by Ubuntu: `mariadb-install-db --help` (`--auth-root-authentication-method`, `--skip-test-db`), `/etc/mysql/mariadb.conf.d/50-server.cnf` (`bind-address = 127.0.0.1`) and `/usr/bin/mariadb-secure-installation` (the anonymous user and the steps it offers), read on December 2, 2026.

---

Previous: [Shell environment, scheduling and archives](03-07_linux-ops.md) (Lesson 3.7)

[Module 3 overview](00_Module_overview.md)

Next: [Reading Python and Bash scripts](03-09_reading-python-and-bash-scripts.md) (Lesson 3.9)
