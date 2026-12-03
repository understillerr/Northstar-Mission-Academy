# Lesson 3.6: Hardening Linux

Module 3: Linux fundamentals · about 85 minutes · status: published · facts checked 2026-10-29

## Why this matters

Northstar Research runs its public research portal on a Linux server. One morning, a researcher reports that the portal's upload page is acting strangely. The team finds that an attacker used a flaw in the web application to run commands as the web server's account.

What happens next depends on choices made months earlier. On a default, loosely configured server, the attacker can read anything that account can read: configuration files with database passwords, other users' uploads, maybe more. On a hardened server, the web server process is confined by a policy that lets it read web content and nothing else, it holds only the specific privileges it needs, and the flaw it was exploited through may have been patched weeks ago.

**Hardening** means reducing a system's attack surface and limiting the damage when something does go wrong: turning off what isn't needed, confining what remains, and keeping it patched. A system's attack surface is everything an attacker could try to reach or misuse: each running service, each program waiting for network connections, each installed program and account. Less running means less to attack. You'll take a read-only look at what's switched on in Try it; the three concept sections cover confining and patching. This lesson covers three of the most important Linux hardening tools. None of them prevents every attack. Each one makes an attacker's foothold smaller, and that's often the difference between a contained incident and a breach.

## Before you start

This lesson builds on the earlier lessons in this module, though it doesn't depend on their details:

- [Users, groups and permissions](03-02_linux-permissions.md) (Lesson 3.2): Linux decides access by owner, group and other permissions, and root bypasses most checks.
- [Software and package trust](03-03_linux-packages.md) (Lesson 3.3): software arrives through signed package repositories managed by apt.
- [Processes and services](03-04_linux-services.md) (Lesson 3.4): long-running programs run as services under specific accounts.

It also uses named snapshots from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7) as a rollback tool.

Run the commands in your WSL2 Ubuntu terminal from Module 1 or in your lab guest; they only read information. The outputs were captured in WSL2 Ubuntu 24.04, where, as you'll see, AppArmor isn't running. The listing of `/var/log/unattended-upgrades/` was captured there on November 12, 2026, and the lab guest steps in Try it were run the same day on an Ubuntu 24.04 Desktop guest in VirtualBox.

## What you'll be able to do

- Explain the difference between discretionary and mandatory access control, and what SELinux and AppArmor add.
- Check whether AppArmor or SELinux is active on a Linux host and which mode it's in.
- Explain how Linux capabilities split root's power, and read a file's capabilities with `getcap`.
- Describe how Ubuntu applies security updates automatically and how to check what's waiting to be installed.
- Plan an update with a rollback path, using snapshots and package holds.

## Mandatory access control with SELinux and AppArmor

### The problem

Ordinary Linux permissions belong to the file's owner. The owner decides who can read or write, and any program running as that owner can do anything the owner can. That works until a program is compromised. If the web server runs as the account `www-data`, an attacker who takes over the web server *is* `www-data`, with every permission that account has, whether the web server needed them or not.

### Discretionary and mandatory access control

The owner-group-other permissions you met in the permissions lesson are **discretionary access control (DAC)**: access is at the discretion of the owner, who can change it. Red Hat's SELinux documentation points out that DAC is also coarse. It can't easily express rules like "this application may only read the logs, while that one may only add to them."

**Mandatory access control (MAC)** adds a second layer. An administrator writes a policy centrally, and users and programs can't override it. Every access must pass the ordinary permission check *and* the MAC policy. Red Hat's documentation notes the order: the MAC check happens only after the ordinary check allows the action.

Linux provides MAC through security modules in the kernel. A module here is a part of the kernel that can be switched on or left off when the system starts. The two you'll meet most often are SELinux and AppArmor.

The picture shows the two checks in order for the web server in the opening story.

![A web server process running as www-data asks to read a file. Gate 1 is the ordinary permission check (DAC): owner, group and others bits set by the file's owner. If it refuses, the access is denied. If it allows, gate 2 runs: the MAC policy, an AppArmor profile or SELinux, which the owner can't override; if the policy has no rule allowing the access, it is denied. Only an access that passes both gates goes ahead. A note below says gate 2 only blocks in enforce or enforcing mode; complain or permissive mode logs but allows, and a program with no profile isn't confined.](assets/03-06-access-gates.svg)

### SELinux

**SELinux** (Security-Enhanced Linux) is the MAC system used by default on Red Hat Enterprise Linux and related distributions. SUSE has moved to it as well: SUSE Linux Enterprise Server 16 and new installs of openSUSE Tumbleweed (since February 2025) use SELinux in place of AppArmor. It gives every process and every resource a label, called a context, and the policy says which labels may access which. The part of the label the rules mostly use is the type, a name that usually ends in `_t`. Anything the policy doesn't explicitly allow is denied.

According to Red Hat's documentation, SELinux has three modes:

- **Enforcing:** the policy is applied and violations are blocked and logged. This is the default and the recommended mode.
- **Permissive:** violations are logged but not blocked. It's useful for debugging and generally unsuitable for production.
- **Disabled:** SELinux is off and stops labeling files, which makes it harder to turn back on. Red Hat's documentation strongly discourages it.

You check the mode with `getenforce`. Red Hat's own example is a web server: its process runs with the type `httpd_t`. The policy has a rule letting `httpd_t` read web content, and no rule for database directories or `/tmp`, so those are denied. If an attacker compromises it, the damage is limited to what that type can reach.

### AppArmor

**AppArmor** is the MAC system loaded by default on Ubuntu, according to Ubuntu's documentation. Debian has enabled it by default since Debian 10. Instead of labels on every file, it uses a **profile** per program: a file listing the paths and privileges that program may use. Profiles live in `/etc/apparmor.d`. By convention a profile file is named after the program's path with the slashes replaced by dots: Ubuntu's own example is `/etc/apparmor.d/bin.ping` for `/bin/ping`. Not every profile on Ubuntu 24.04 follows that convention, so read what a file contains, not just its name.

Ubuntu's documentation describes two modes, and they're the two you'll set by hand:

- **Enforce mode**: violations are blocked and logged.
- **Complain mode**: violations are logged but allowed. It's used for testing or building a new profile.

On Ubuntu 24.04, `aa-status` counts more modes than those two: kill (a violation ends the process), prompt, and unconfined. A profile in unconfined mode names a program but doesn't restrict it. Ubuntu 24.04 uses such profiles mainly as an allow list for one risky kernel feature, unprivileged user namespaces. That feature lets an ordinary program build its own sandbox, and it also exposes kernel code that's normally reserved for root, so Ubuntu 24.04 restricts it to named programs. A later module on containers covers namespaces. For a defender the point is simple: only a profile in enforce mode (or kill mode) blocks anything.

The commands are `aa-status` to see the current state (it has to run as root to read the loaded profiles, so in practice `sudo aa-status`), `aa-complain` to move a profile to complain mode and `aa-enforce` to move it back.

Notice the parallel: SELinux's permissive mode and AppArmor's complain mode both log without blocking. They're tools for building and testing policy, not a place to leave production systems.

### Worked example: is MAC running here?

Before you can rely on MAC, you have to confirm it's on. Here's the check on the WSL2 Ubuntu 24.04 terminal used for this lesson. First, ask the kernel which security modules are loaded:

**Linux**

```bash
# Ask the kernel which security modules are loaded
cat /sys/kernel/security/lsm
```

Output:

```text
cat: /sys/kernel/security/lsm: No such file or directory
```

There's no list at all. The folder `/sys/kernel/security` exists but is empty, because the security filesystem that publishes the list isn't mounted here. Next, ask the AppArmor module directly whether it's enabled:

**Linux**

```bash
# Ask the AppArmor module directly whether it is enabled (Y or N)
cat /sys/module/apparmor/parameters/enabled
```

Output:

```text
N
```

Finally, try the status tool as an ordinary user:

**Linux**

```bash
# Try AppArmor's status tool as an ordinary user
aa-status
```

Output:

```text
apparmor filesystem is not mounted.
apparmor module is loaded.
```

Read each result for what it does and doesn't prove:

1. **AppArmor is present but not enabled.** The kernel includes the module and it answers, but it says `N`, and `aa-status` can't find AppArmor's filesystem. Canonical's WSL documentation says AppArmor is installed in Ubuntu on WSL but not yet enabled, because it needs features the WSL kernel doesn't provide.
2. **So no service here is confined by MAC.** That's a finding, not a failed check: on this machine the MAC layer is missing, and protection has to come from permissions, capabilities and updates. Write it down.
3. **On a regular Ubuntu install the answer differs.** In a lab guest, `/sys/kernel/security/lsm` lists `apparmor`, the module says `Y`, and `sudo aa-status` shows how many profiles are in each mode and which processes are confined. Even there, a loaded module isn't a confined service: the question for the portal server is whether *the web server* has a profile in enforce mode.

On a Red Hat family system, the equivalent first check is `getenforce`, which should print `Enforcing`.

### Check your understanding

1. A file's owner can change its permissions at will. Is that discretionary or mandatory access control, and why does it matter when a program is compromised?
2. A colleague puts the web server's AppArmor profile into complain mode to fix an error, then forgets about it. What protection has the server lost?
3. Why is "the AppArmor module is loaded" not enough evidence that the web server is confined?

## Linux capabilities

### The problem

Traditionally, Linux has two kinds of process: root, which bypasses nearly all permission checks, and everyone else. That's a bad fit for most programs. The `ping` command needs exactly one special power, to send raw network packets, but historically it got all of root's power to do it. Any flaw in `ping` was then a flaw running as root. (A packet is one small unit of data sent over a network. Normally the kernel builds packets on a program's behalf. A raw packet is one the program builds itself, byte by byte, which could be used to forge traffic, so the kernel treats it as a privilege. Module 4 covers packets.)

### Splitting root into pieces

The Linux manual describes **capabilities** as root's privileges divided into separate units that can be enabled or disabled independently. Since Linux 2.2, instead of "all or nothing," a program can hold only the specific powers it needs. A few examples from the manual:

- `CAP_NET_RAW` allows raw and packet sockets, which `ping` uses. A socket is a program's endpoint for network traffic.
- `CAP_NET_BIND_SERVICE` allows binding to network ports below 1024, which a web server needs for port 80 or 443. A port is a number that says which program on a machine a network connection is for, and binding means claiming one. Module 4 covers ports.
- `CAP_SYS_ADMIN` covers a huge range of administrative actions. The manual itself calls it "overloaded." Granting it is close to granting root.

Each process carries five capability sets: permitted, inheritable, effective, bounding and ambient. Three matter most for now:

- The permitted set is the pool of capabilities the process is allowed to switch on. Nothing can be effective unless it's permitted.
- The **effective set** is what the kernel actually checks when the process tries something privileged.
- The **bounding set** limits which capabilities the process can gain when it starts another program. A capability dropped from it can't be put back, so dropping is a one-way hardening step. It isn't a perfect ceiling: dropping a capability from the bounding set doesn't take it away from a process that already holds it, and the manual describes a narrow route through the inheritable set that the bounding set doesn't block.

The inheritable and ambient sets control which capabilities survive when one program starts another. You'll see all five names in the worked example, and you can leave those two at that for now.

**File capabilities** attach capabilities to a program file, so that when anyone runs it, the program receives just those capabilities and nothing more. This is how modern distributions give `ping` its one power without making it run as root.

### Worked example: how does `ping` get its power?

Start by listing the capabilities attached to the `ping` program. `getcap` prints the file capabilities of each file you name:

**Linux**

```bash
# Print the file capabilities attached to the ping program
getcap /usr/bin/ping
```

Output:

```text
/usr/bin/ping cap_net_raw=ep
```

Read `cap_net_raw=ep` piece by piece. The capability is `cap_net_raw`. The `p` means it's in the permitted set when the program runs, and the `e` is the effective flag, meaning it's switched on immediately. So `ping` runs with exactly one extra power: raw network packets. It can't read other users' files or load kernel modules (add code to the running kernel), because it doesn't hold those capabilities.

If `getcap` prints nothing for `ping` on a release newer than Ubuntu 24.04, that isn't a fault. Newer `ping` packages drop the file capability and rely on a kernel setting, `net.ipv4.ping_group_range`, that lets ordinary users open a socket that can only send pings. That's less privilege still.

The kernel shows each capability set as a hexadecimal number in which every bit stands for one capability: 1 means present, 0 means absent. You learned to read hexadecimal in [How computers represent data](../02_How_computers_work/02-01_data-representation.md) (Lesson 2.1). The `capsh` tool decodes them:

**Linux**

```bash
# Decode a capability number (hexadecimal, one bit per capability) into its name
capsh --decode=0000000000002000
```

Output:

```text
0x0000000000002000=cap_net_raw
```

One bit, one capability. Now look at what the current shell holds:

**Linux**

```bash
# Print the capability sets this process holds, from its status file
grep Cap /proc/self/status
# Decode the bounding set: awk prints the second field of the CapBnd line and $( ) hands it to capsh
capsh --decode=$(awk '/^CapBnd/ {print $2}' /proc/self/status)
```

Output:

```text
CapInh:	0000000000000000
CapPrm:	0000000000000000
CapEff:	0000000000000000
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
0x000001ffffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read,cap_perfmon,cap_bpf,cap_checkpoint_restore
```

The first command prints every line containing `Cap` from `/proc/self/status`, the kernel's status file for whichever process reads it. Here the reader is `grep` itself, which your shell started, so the values are what a program started from your shell holds. In the second command, `$( )` runs the command inside it first and pastes its output into the outer command: `awk` finds the line starting with `CapBnd` and prints its second field, the hex value, and `capsh` decodes that value.

For an ordinary user, the inheritable (`CapInh`), permitted (`CapPrm`), effective (`CapEff`) and ambient (`CapAmb`) sets are all zero: this shell holds no special powers. The bounding set, `CapBnd`, is the limit on what a program started from this shell could gain, for example a setuid-root program or one with file capabilities. Here it's `000001ffffffffff`, every capability this kernel knows, and `capsh` decodes it into the full list of 41 names. That's normal on an ordinary login, because the ceiling hasn't been lowered. Hardened services lower it. In a systemd unit file like the ones you read in [Processes and services](03-04_linux-services.md) (Lesson 3.4), the line `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` removes every other capability from the service's bounding set, and `AmbientCapabilities=CAP_NET_BIND_SERVICE` hands that one capability to a service running as the ordinary account named by `User=`. Together they let a web server claim port 443 without ever being root, and a compromised service can't gain powers such as `cap_sys_admin` by starting another program.

The defender's lesson: when you review a server, list file capabilities with `getcap -r` on the program folders (`-r` searches a folder and everything under it), and treat anything holding broad capabilities, especially `cap_sys_admin`, as a finding to justify.

### Check your understanding

4. Why is giving `ping` the `cap_net_raw` capability safer than making it run as root?
5. A web server's program file shows `cap_net_bind_service=ep` in `getcap`. What do the `e` and the `p` mean, and what does this let the server do without being root?
6. A review finds a custom backup script's program file holding `cap_sys_admin`. Why should that be treated as a serious finding?

## Updates and rollback

### The problem

Attackers routinely use flaws that already have a published fix. The vulnerability is public, the patch exists, and the server simply hasn't installed it. The Equifax breach in [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1) is exactly this: the fix had been available for about two months. But administrators also hesitate to update, because an update can break a working service. Hardening means solving both problems: apply security fixes quickly, and always have a way back.

### Automatic security updates on Ubuntu

Ubuntu ships a package called **unattended upgrades** that installs security fixes automatically. According to Ubuntu's documentation, two files control it:

- `/etc/apt/apt.conf.d/20auto-upgrades` decides whether the package lists refresh and whether upgrades run, and how often, in days.
- `/etc/apt/apt.conf.d/50unattended-upgrades` decides which sources are allowed, which packages are blocked, and how reboots are handled.

By default, only official Ubuntu security sources (plus Expanded Security Maintenance where the system has it) are allowed. Expanded Security Maintenance (ESM) is extra, longer-running security coverage included with Canonical's Ubuntu Pro subscription. On a system without Ubuntu Pro, the ESM lines have nothing to install from. General updates are not installed automatically. Automatic reboots are off by default, so a kernel fix can sit installed but not running until someone restarts the machine. When an installed update needs a restart, Ubuntu creates the file `/var/run/reboot-required`; if that file exists, a reboot is pending. Ubuntu Pro's Livepatch service can apply fixes for high and critical kernel vulnerabilities to the running kernel, which buys time until a planned restart. WSL2 is a special case: its kernel is maintained by Microsoft and isn't an Ubuntu package, so unattended upgrades never touches it. Each run is logged under `/var/log/unattended-upgrades/`, and Ubuntu recommends `sudo unattended-upgrade -v --dry-run` to see what a run would do without changing anything.

### Rollback

A **rollback** is a planned way to return a system to its state before a change. Three tools give you one:

- Snapshots, for virtual machines: take a named snapshot before updating, exactly as you practiced in the lab lesson.
- **Package holds:** `apt-mark hold <package>` marks a package so apt won't automatically install, upgrade or remove it, and `apt-mark unhold` releases it. A **package hold** buys time when a known update breaks something, but every held package is a fix you're not receiving, so a hold needs an owner and an end date.
- **Staged updates:** update a test system first, then production. You'll see staged deployment in detail in the vulnerability management module.

### Worked example: what's waiting on this server?

Check the automatic update settings first:

**Linux**

```bash
# Print the automatic update settings
cat /etc/apt/apt.conf.d/20auto-upgrades
```

Output:

```text
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
```

Both are `1`: the package lists refresh daily and unattended upgrades run daily. Next, see which sources it's allowed to install from:

**Linux**

```bash
# Print, with line numbers (-n), the lines that list which sources unattended upgrades may install from
grep -n '"${distro_id}' /etc/apt/apt.conf.d/50unattended-upgrades
```

Output:

```text
7:	"${distro_id}:${distro_codename}";
8:	"${distro_id}:${distro_codename}-security";
13:	"${distro_id}ESMApps:${distro_codename}-apps-security";
14:	"${distro_id}ESM:${distro_codename}-infra-security";
15://	"${distro_id}:${distro_codename}-updates";
16://	"${distro_id}:${distro_codename}-proposed";
17://	"${distro_id}:${distro_codename}-backports";
```

The `-n` option makes `grep` print each matching line's number in the file. The single quotes stop the shell from treating `${distro_id}` as one of its own variables, so `grep` searches for that exact text. In the file, `${distro_id}` and `${distro_codename}` are placeholders that unattended upgrades fills in with this system's values, `Ubuntu` and `noble`, so line 8 reads as `Ubuntu:noble-security`.

Lines 8, 13 and 14 allow security sources. Line 7 is the release itself, which never changes after release day, so in practice only the security lines bring new packages. Line 15, general updates, starts with `//`, so it's commented out. That matches Ubuntu's documented default. Now see what's waiting:

**Linux**

```bash
# List the packages that have an update waiting (2>/dev/null hides apt's warning)
apt list --upgradable 2>/dev/null
```

Output:

```text
Listing...
```

The `2>/dev/null` on the end throws away warning and error messages so only the list shows. Nothing was waiting on this machine at the time of the run, so only the header printed. The list is only as fresh as the last refresh of the package lists, which the daily automatic run does for you. When packages are waiting, read the source after each slash: one listed with `noble-security` comes from a security source, so unattended upgrades may install it; one listed only with `noble-updates` waits for someone to update by hand, because that line is commented out. Even by hand, a `noble-updates` package may be kept back for a while by phased updates, Ubuntu's staged rollout of an update to a growing share of machines. Security updates are never phased.

Finally, check for holds:

**Linux**

```bash
# List the packages on hold
apt-mark showhold
```

This printed nothing, meaning no packages are held. Putting it together for a handoff note: automatic security updates are on, nothing is waiting, and nothing is held. What this check *doesn't* show is whether the last run succeeded. That's recorded in `/var/log/unattended-upgrades/`, a folder the package sets up for root and the `adm` group only. The first account created on an Ubuntu install is normally a member of `adm`, so try listing it:

**Linux**

```bash
# Long-list the unattended upgrades log folder
ls -l /var/log/unattended-upgrades/
```

Output:

```text
total 8
-rw-r--r-- 1 root adm  2421 Nov 12 09:26 unattended-upgrades-dpkg.log
-rw-r--r-- 1 root root    0 Nov  7 21:06 unattended-upgrades-shutdown.log
-rw-r--r-- 1 root root 2161 Nov 12 09:26 unattended-upgrades.log
```

If you get a listing, the log of each run is in that folder and you can read it without `sudo`. If you get a permission error instead, your account isn't in `adm`: run `id` to confirm, and record the log as something you couldn't check.

### Check your understanding

7. On a default Ubuntu system, why might a kernel security fix be installed but not yet protecting the machine?
8. Your team holds a package because its update breaks the portal. What two things should be recorded with that hold, and why?

## Common mistakes

**Disabling SELinux or AppArmor to make an error go away.** When a confined service fails, turning MAC off "fixes" it and removes a whole layer of protection. Red Hat strongly discourages disabling SELinux. Use permissive or complain mode briefly to see what's being blocked, fix the policy, and return to enforcing.

**Leaving profiles in complain mode.** Complain mode logs and allows. A profile left there after testing looks like protection on paper and blocks nothing. Check with `sudo aa-status` that production services are in enforce mode.

**Running services as root when one capability would do.** A web server that needs port 443 needs `CAP_NET_BIND_SERVICE`, not all of root. Grant the specific capability, and treat broad ones like `cap_sys_admin` as findings.

**Assuming automatic updates mean fully patched.** Unattended upgrades installs security fixes by default, not general updates, and doesn't reboot by default. Check what's waiting and whether `/var/run/reboot-required` exists.

**Holding packages forever.** A hold is a temporary rollback tool. Without an owner and an end date, it quietly becomes an unpatched vulnerability.

## Try it

This exercise takes about 45 minutes. Use your WSL2 terminal or your Ubuntu lab guest. Parts 1 to 5 only read information and need no `sudo`. Two steps are marked lab guest only; each says what a WSL2-only learner does instead. Keep a notes file open and write down what you see as you go.

**Part 1: Is MAC running here?**

Purpose: confirm whether a mandatory access control layer is active before you rely on it.

Do:

**Linux**

```bash
# Ask the kernel which security modules are loaded
cat /sys/kernel/security/lsm
# Ask whether AppArmor is enabled (Y or N)
cat /sys/module/apparmor/parameters/enabled
```

Expected: in WSL2, the same two results as the worked example: no `lsm` file, then `N`. In a lab guest, a comma-separated list that includes `apparmor`, then `Y`.

The next command needs `sudo`, so it's for the lab guest only:

```
sudo aa-status
```

Record the number of profiles it reports in each mode. If you work only in WSL2, skip it and record "AppArmor not enabled, so there are no profiles to count".

If it differs: a lab guest that prints `N`, or a list without `apparmor`, has had AppArmor turned off, and that's your finding. If `sudo` asks for a password you can't give, skip the step and note why.

**Part 2: What's switched on?**

Purpose: hardening starts with turning off what isn't needed, and you can't do that until you know what's on. This is a read-only look. You won't turn anything off.

Do:

**Linux**

```bash
# List the services set to start automatically (enabled), straight to the terminal (--no-pager)
systemctl list-unit-files --type=service --state=enabled --no-pager
# List listening (-l) TCP (-t) sockets, with port numbers instead of names (-n)
ss -tln
```

The first command lists the services that are set to start automatically. `--no-pager` prints the list straight to the terminal. The second lists sockets that are waiting for network connections: `-t` shows TCP sockets (TCP is the most common kind of network connection), `-l` shows only listening ones and `-n` shows plain numbers. Module 4 covers TCP and ports.

Expected: a table of service unit files, then a table with one row for each listening socket, which may have no rows at all. In the `ss` table, the number after the last colon of the local address is the port. An address that starts with `127.` can be reached only from the machine itself.

Now pick three of the enabled services. For each, write one line: what it's for (`systemctl status` followed by the unit name shows a one-line description) and whether Northstar Research's portal server would need it.

If it differs: if `systemctl` reports that systemd isn't running, your WSL2 doesn't have systemd switched on. Do this part in the lab guest, or record that you couldn't list services and why. If `ss` isn't found, record that and move on.

**Part 3: Which files carry capabilities?**

Purpose: find every program that receives extra power when it runs, and confirm your own shell has none.

Do:

**Linux**

```bash
# List file capabilities in both program folders and everything under them (-r), hiding errors about unreadable files
getcap -r /usr/bin /usr/sbin 2>/dev/null
# Print the capability sets your shell's process holds
grep Cap /proc/self/status
```

`-r` searches each folder and everything under it, and `2>/dev/null` hides error messages about files you can't read.

Expected: from `getcap`, a short list with one line per file in the same form as the worked example. From `grep`, the five `Cap` lines, with `CapPrm` and `CapEff` all zeros. List every file and the capability it holds, and mark any that hold `cap_sys_admin`.

If it differs: no output from `getcap` means no file in those folders has capabilities, which is normal on releases where `ping` no longer uses one. If `CapPrm` or `CapEff` isn't all zeros, you're in a root shell or another privileged shell: note it, and close it before you go on.

**Part 4: Are security updates automatic, and what's waiting?**

Purpose: check that security fixes install on their own and see what hasn't been installed yet.

Do:

**Linux**

```bash
# Print the automatic update settings
cat /etc/apt/apt.conf.d/20auto-upgrades
# List the packages with an update waiting
apt list --upgradable 2>/dev/null
```

Expected: two lines ending in `"1";`, then the `Listing...` header followed by one line for each waiting package, or by nothing. Count the waiting packages whose line contains `-security`.

If it differs: if the first file is missing, or a value is `"0"`, automatic updates are switched off for that action. That's a finding to record, not something to fix here.

**Part 5: Is a reboot pending, and did the last run work?**

Purpose: an installed fix that needs a restart isn't protecting you yet, and a setting that says "on" doesn't prove the last run succeeded.

Do:

**Linux**

```bash
# Check for the file that means a reboot is pending
ls /var/run/reboot-required
# Long-list the unattended upgrades log files
ls -l /var/log/unattended-upgrades/
# Print the last 5 lines of the most recent run's log
tail -n 5 /var/log/unattended-upgrades/unattended-upgrades.log
```

`tail -n 5` prints the last five lines of a file.

Expected: the first command either prints the file's path back, which means a reboot is pending, or says there's no such file, which means none is pending. Both are valid results. The second lists the log files. The third shows the end of the most recent run's log, each line starting with a date and time.

If it differs: a permission error on the second or third command means your account isn't in the `adm` group. Run `id` to confirm, and record the log as something you couldn't check. If the log file doesn't exist, unattended upgrades hasn't run on this machine yet. Record that too.

**Part 6: Plan an update with a way back.**

Purpose: practise planning an update so that you can undo it.

Do: first preview what an upgrade would change, without changing anything.

**Linux**

```bash
# Simulate (-s) an upgrade: apt prints what it would do and changes nothing
apt-get -s upgrade
```

`-s` means simulate: apt prints what it would do and does nothing. Run as an ordinary user, it adds a note that this is only a simulation.

Expected: one line beginning `Inst` for each package that would be upgraded, or none if nothing is waiting, and no change to the system.

Then write a five-line rollback plan for updating Northstar Research's portal server:

1. What you'd check before the update (what's waiting, existing holds, a pending reboot).
2. The snapshot you'd take: its name and when you'd take it.
3. Where you'd install the update first.
4. How you'd confirm the portal still works afterwards.
5. What you'd do if it breaks, including who owns any package hold and the date it ends.

The next commands need `sudo` and change package state, so they're for the lab guest only. Take a named snapshot first, as you did in [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7):

```
sudo apt-mark hold nano
apt-mark showhold
sudo apt-mark unhold nano
apt-mark showhold
```

Expected: the first `apt-mark showhold` prints `nano`, and the second prints nothing. If you work only in WSL2, run `apt-mark showhold` on its own, which needs no `sudo`, and write the exact hold and unhold commands into line 5 of your plan.

If it differs: if `nano` isn't installed on your guest, use any installed package name instead. If the package is still listed after the unhold, check the spelling and run the unhold again. Don't leave the hold in place.

**Part 7: Write the evidence note.**

Purpose: turn what you saw into something a colleague can act on.

Do: write five lines, one each for MAC, enabled services and listening sockets, capabilities, and updates (including whether a reboot is pending), and a last line naming one thing you couldn't check and why.

Expected: each line states what you observed and, separately, what you conclude from it, as you practised in [Reasoning from evidence](../01_Security_orientation/01-05_evidence-reasoning.md) (Lesson 1.5).

If it differs: if a line contains only a conclusion, such as "updates are fine", go back and add the observation it rests on.

## Summary

- Hardening reduces attack surface and limits the damage when a service is compromised.
- Discretionary access control is set by owners; mandatory access control is set by central policy that programs can't override.
- SELinux (Red Hat family, and SUSE since 2025) uses labels and enforcing, permissive or disabled modes; AppArmor (Ubuntu and Debian) uses per-program profiles, mainly in enforce or complain mode.
- Capabilities split root into separate powers, so a program like `ping` can hold only `cap_net_raw`.
- `getcap` shows file capabilities; `cap_sys_admin` is nearly root and should be justified.
- Ubuntu's unattended upgrades installs security fixes by default but not general updates, and doesn't reboot by default.
- Every update needs a rollback path: snapshots, temporary package holds with an owner and end date, and staged deployment.

### Key terms

- **Hardening:** Reducing a system's attack surface and limiting the damage when something goes wrong.
- **Discretionary access control (DAC):** Access control set at the discretion of a resource's owner, such as Linux owner, group and other permissions.
- **Mandatory access control (MAC):** Access control set by a central policy that users and programs can't override.
- **SELinux:** Security-Enhanced Linux, a label-based MAC system used by default on Red Hat family distributions.
- **AppArmor:** A profile-based MAC system loaded by default on Ubuntu.
- **Profile:** An AppArmor file listing the paths and privileges one program may use.
- **Enforce mode:** The AppArmor mode that blocks and logs violations.
- **Complain mode:** The AppArmor mode that logs violations but allows them.
- **Capabilities:** Root's privileges divided into separate units that can be granted independently.
- **Effective set:** The capabilities the kernel actually checks for a process.
- **Bounding set:** The limit on the capabilities a process can gain when it starts another program; capabilities can be dropped from it but not restored.
- **File capabilities:** Capabilities attached to a program file and granted to it when it runs.
- **Unattended upgrades:** Ubuntu's package for installing security updates automatically.
- **Rollback:** A planned way to return a system to its state before a change.
- **Package hold:** A mark that stops apt from automatically installing, upgrading or removing a package.

## Check your answers

1. **Discretionary.** The owner decides. When a program running as that owner is compromised, the attacker gets every permission the owner has, because nothing above the owner limits it.
2. **The blocking.** In complain mode, violations are logged but allowed, so a compromised web server can do whatever its account's ordinary permissions allow.
3. **Because a service without a profile isn't confined.** The module being loaded proves the mechanism exists. You still have to check that the web server has a profile and that it's in enforce mode.
4. **It limits the damage of a flaw.** With only `cap_net_raw`, a compromised `ping` can send raw packets but can't do the other things root can, such as reading any file.
5. **`p` means permitted and `e` means effective.** The capability is in the permitted set when the program runs, and the effective flag switches it on immediately. So the server can claim a port below 1024, such as 443, while running as an ordinary account with none of root's other powers.
6. **Because `cap_sys_admin` is close to full root.** The manual calls it overloaded. A flaw in that script could give an attacker most of root's power, so the capability needs a clear justification or removal.
7. **Because automatic reboots are off by default.** The new kernel is installed, but the machine keeps running the old one until it restarts.
8. **An owner and an end date (or review date).** Every held package is a fix you're not getting. Without someone responsible and a deadline, the hold becomes a permanent unpatched vulnerability.

**Try it answers.**

1. In WSL2, `lsm` is missing and AppArmor reports `N`: record that MAC isn't running, which is a finding. A typical Ubuntu guest lists `apparmor` among the loaded modules, and `sudo aa-status` reports a count for each mode. On the Ubuntu 24.04 Desktop guest used for this course it reported 156 profiles loaded: 60 in enforce mode, 5 in complain mode and 91 in unconfined mode, and the unconfined ones restrict nothing. Without `sudo` it refuses with `You do not have enough privilege to read the profile set.` Exact counts vary by version and installed software.
2. Your two tables won't match anyone else's, so there's no single right answer. A strong line names the service's job and makes a call, for example "keeps the clock correct: needed" or "can't tie this to serving the portal: candidate to turn off after checking what depends on it". A listening socket on an address that doesn't start with `127.` deserves the same question, because other machines can reach it.
3. In the WSL2 Ubuntu 24.04 run for this lesson, only `ping` holds a capability (`cap_net_raw`). Other systems add `mtr-packet` and a few other tools. You're unlikely to see `cap_sys_admin` on a fresh install; if you do, note which file and look up why. All zeros in `CapPrm` and `CapEff` means your shell holds no capabilities, which is what you want for everyday work.
4. Your count depends on when the system was last updated. If you just installed all updates during Mission 1, the list may be empty, which is a valid result to record.
5. Either answer to the reboot check is valid; what matters is that you recorded which one you got. If you could read the log, note the date and time of the last run and compare it with today: a last run several days old on a machine that's been switched on is worth a line in your note.
6. A strong plan is specific. For example: "1. Checked: 3 security updates waiting, no holds, no reboot pending. 2. Snapshot `before-portal-update`, taken with the guest shut down, just before the update. 3. Install on the test copy of the portal first. 4. Load the upload page and check the web server's service status and journal. 5. If it breaks: restore the snapshot, then hold the one package that caused it; hold owned by me, review in 7 days." In the guest, `nano` appears in `apt-mark showhold` after the hold and is gone after the unhold.
7. A strong note separates observation from interpretation and names a real gap, for example: "Couldn't run `sudo aa-status` in WSL2 because AppArmor isn't enabled there, so I have no profile counts." Disk encryption is a separate hardening control; a later lesson on encryption at rest and in transit covers it.

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Linux manual, [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) (capabilities as units of root privilege; CAP_NET_RAW, CAP_NET_BIND_SERVICE, CAP_SYS_ADMIN; file capabilities; thread capability sets), accessed October 29, 2026.
- Red Hat, [Using SELinux, Chapter 1: Getting started with SELinux](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/getting-started-with-selinux_using-selinux) (DAC and MAC, contexts, modes, the confined web server example), accessed October 29, 2026.
- Ubuntu, [AppArmor](https://ubuntu.com/server/docs/how-to/security/apparmor/) (loaded by default, profiles, enforce and complain modes, commands), accessed October 29, 2026.
- Ubuntu, [Automatic updates](https://ubuntu.com/server/docs/how-to/software/automatic-updates/) (unattended-upgrades configuration, default sources, logs, reboots, dry run), accessed October 29, 2026.
- Ubuntu manual, [apt-mark(8)](https://manpages.ubuntu.com/manpages/noble/man8/apt-mark.8.html) (hold, unhold, showhold).
- Canonical, [Security overview for Ubuntu on WSL](https://ubuntu.com/wsl/docs/latest/explanation/security-overview/) (AppArmor installed but not enabled on WSL; the WSL kernel is maintained by Microsoft), accessed November 12, 2026.
- Ubuntu manual, [aa-status(8)](https://manpages.ubuntu.com/manpages/noble/man8/aa-status.8.html) (the modes it counts; must run as root).
- Ubuntu, [Ubuntu 24.04 LTS release notes](https://documentation.ubuntu.com/release-notes/24.04/) (restriction of unprivileged user namespaces; the unconfined profile mode), accessed November 12, 2026.
- Ubuntu, [Restricted unprivileged user namespaces are coming to Ubuntu 23.10](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces) (what the feature is and how AppArmor profiles allow it per program), accessed November 12, 2026.
- SUSE, [SUSE Linux Enterprise Server 16.0 Release Notes](https://documentation.suse.com/releasenotes/sles/16.0/) (SELinux replaces AppArmor and is enforcing by default), accessed November 12, 2026.
- openSUSE News, [Tumbleweed Adopts SELinux as Default](https://news.opensuse.org/2025/02/13/tw-plans-to-adopt-selinux-as-default/) (new installations, February 2025), accessed November 12, 2026.
- Debian, [Debian 10 "buster" released](https://chronicles.debian.org/www/News/2019/20190706) (AppArmor installed and enabled by default), accessed November 12, 2026.
- systemd, [systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) (CapabilityBoundingSet=, AmbientCapabilities=), accessed November 12, 2026.
- Ubuntu foundations-bugs list, [Bug 2089938: iputils 3:20240905-1 doesn't work for unprivileged users](https://lists.snapcraft.io/archives/foundations-bugs/2024-November/528057.html) (newer ping packages drop the file capability and rely on net.ipv4.ping_group_range), accessed November 12, 2026.
- Canonical, [Ubuntu Expanded Security Maintenance](https://ubuntu.com/security/esm) (ESM is included with Ubuntu Pro) and [Livepatch](https://ubuntu.com/security/livepatch) (kernel fixes without a reboot), accessed November 12, 2026.
- Ubuntu, [About apt upgrade and phased updates](https://ubuntu.com/server/docs/explanation/software/about-apt-upgrade-and-phased-updates/) (phasing; security updates are never phased), accessed November 12, 2026.
- unattended-upgrades source, [debian/postinst](https://raw.githubusercontent.com/mvo5/unattended-upgrades/master/debian/postinst) (log folder owned by root and group adm, mode 0750), accessed November 12, 2026.
- Ubuntu manual, [apt-get(8)](https://manpages.ubuntu.com/manpages/noble/man8/apt-get.8.html) (the -s simulation option), [ss(8)](https://manpages.ubuntu.com/manpages/noble/man8/ss.8.html) (-t, -l, -n) and [systemctl(1)](https://manpages.ubuntu.com/manpages/noble/man1/systemctl.1.html) (list-unit-files).
- Further reading: [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks), consensus hardening guides for Ubuntu, Red Hat Enterprise Linux and other systems.

---

Previous: [Linux logging and auditing](03-05_linux-logging.md) (Lesson 3.5)

[Module 3 overview](00_Module_overview.md)

Next: [Shell environment, scheduling and archives](03-07_linux-ops.md) (Lesson 3.7)
