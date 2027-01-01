# Lesson 24.2: Hardening containers

Module 24: Containers and Kubernetes · about 90 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On March 3, 2022, Yuval Avrahami of Palo Alto Networks Unit 42 published an analysis of CVE-2022-0492, a Linux kernel bug in the cgroup version 1 "release agent" feature. The kernel did not check that a process setting the release agent had the CAP_SYS_ADMIN capability, and the release agent runs as full root on the host. A malicious container could use it to escape.

What makes the write-up worth reading is its list of conditions. A container could only escape if it ran as root (or without the no_new_privs flag), ran without AppArmor or SELinux, ran without seccomp, sat on a host that allows unprivileged user namespaces, and was in a root cgroup v1 group. Unit 42 put it plainly: containers running with AppArmor, SELinux or seccomp were protected, because seccomp blocks the `unshare` call the exploit needed and AppArmor and SELinux block the mount. It was the third kernel escape bug in a few months where those same settings were enough.

The lesson for a reviewer is that a container's defaults and its runtime options decide whether a kernel bug becomes a host takeover. Joe Doe's (`jdoe`) run settings for portal-export switch several of those defaults off. This lesson teaches you to see that and to fix it.

## Before you start

- Complete [How containers isolate](24-01_container-isolation.md) (Lesson 24.1): user namespaces, cgroups and the layer model are used here.
- Recall capabilities, AppArmor and SELinux from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6).
- Work as an ordinary user in WSL2 Ubuntu 24.04, the course's test system. No container runtime is needed. This lesson uses util-linux (`unshare`, `setpriv`), libcap's `capsh`, systemd user units, busybox and Python 3 with PyYAML. The lesson was first run on Kali Rolling; the outputs below come from WSL2 and were re-confirmed there on November 13, 2026 (Ubuntu 24.04.5, kernel 6.18.58.1, Python 3.12.3, util-linux 2.39.3, libcap2-bin 2.66, systemd 255.4, busybox-static 1.36.1, PyYAML 6.0.1).

The mkroot and read-only blocks need the busybox program at `/usr/bin/busybox`, which Ubuntu's busybox-static package provides (the test system already had version 1:1.36.1-6ubuntu3.1). If `ls /usr/bin/busybox` says it is missing, install the package. This changes the system, needs internet and your sudo password, and is for WSL2 or the lab guest only:

**Linux**
```
# Install busybox-static
sudo apt install busybox-static
```

Without busybox, the mkroot block stops at the `cp` of `/usr/bin/busybox` (`set -e` ends the block there) and the read-only block after it fails too. If you can't install it, read those two blocks' captured outputs instead.

The labs also need unprivileged user namespaces: every `unshare -r` or `-Ur` command creates one as your ordinary user. WSL2's kernel allows this. On a stock Ubuntu 24.04 VM or desktop it is restricted: the 24.04 release notes say the Ubuntu kernel, together with AppArmor, now restricts unprivileged user namespaces for unprivileged, unconfined programs. Check with `sysctl kernel.apparmor_restrict_unprivileged_userns` (in WSL2 that setting does not exist). If the value is 1, those blocks stop with `unshare: write failed /proc/self/uid_map: Operation not permitted`. That setting is a system-wide security control and this course does not ask you to change it: on such a VM, read the captured outputs, or do the labs in WSL2.

The run settings, images and names are made up and labeled FAKE. Where this lesson describes Docker's behavior, it comes from Docker's documentation; Docker itself was not run.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain why a container should run as a non-root user and with a dropped capability set.
- Decode a capability mask and recognize the capabilities that are dangerous to add.
- Explain what a privileged container and the no new privileges flag change.
- Use a minimal image, a read-only root filesystem and a seccomp filter to shrink what an attacker can do inside a container.

## Non-root, capabilities and privileges

### The problem

Joe's Compose-style run file for portal-export says `user: "0"`, adds the `NET_ADMIN` capability "so the export can fix its routes," and sets `seccomp:unconfined` because something failed once during testing. Each line made a problem go away. Each one also removes a wall that, in the CVE-2022-0492 case, decided whether an escape worked.

### Root in a container

In [How containers isolate](24-01_container-isolation.md) (Lesson 24.1) you saw that root inside a user namespace is an ordinary user outside. That protection only exists when the runtime actually maps container root through a user namespace. When it does not, uid 0 in the container is uid 0 on the host, held back only by the remaining walls. Docker is the common example: its default daemon does not use one, as the `uid_map` check in that lesson showed. Check how your runtime is configured; do not assume.

The simplest fix does not depend on the runtime: run the application as a non-root user. Most applications, portal-export included, do not need root at all. The image can set a user (the 24.1 image set `User: "10001"`), and the run settings can force one. If the process is compromised, the attacker starts as that user.

### Capabilities in containers

Capabilities split root's powers into separate units ([Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6) covered them on a normal host). A container runtime starts its processes with a reduced set. Docker's engine source lists its default set as 14 capabilities: AUDIT_WRITE, CHOWN, DAC_OVERRIDE, FOWNER, FSETID, KILL, MKNOD, NET_BIND_SERVICE, NET_RAW, SETFCAP, SETGID, SETPCAP, SETUID and SYS_CHROOT. Datadog's rule for the CIS Docker Benchmark (a compliance checklist; Module 27 covers such programs) advises dropping NET_RAW when it is not needed, because it lets a container craft raw packets and spoof traffic.

Some capabilities should almost never be added. The capabilities manual calls CAP_SYS_ADMIN overloaded and says it "can plausibly be called 'the new root'." CAP_NET_ADMIN lets a process reconfigure interfaces, firewall rules and routes. The safest pattern is to drop everything and add back only what a named need requires.

### Worked example: read and drop capabilities

`capdecode.py` turns the hex masks in `/proc/<pid>/status` into names, or builds a mask from names. The block decodes three real masks, builds the mask for Docker's documented default list, and checks that against `capsh --decode`, so you are not trusting the script's table alone.

A capability mask is a number, shown in hex, in which each capability is one bit: capability 0 (chown) is the lowest bit, capability 21 (sys_admin) is bit 21, and so on up to 40 (checkpoint_restore), the last one the kernel defines. In the script, `mask >> i & 1` shifts the mask right by `i` places and keeps the lowest bit, so it is 1 when capability `i` is present; `sum(1 << ...)` goes the other way and sets one bit per name. `awk '/^CapEff/{print $2}'` prints the second field of the `CapEff:` line, the effective set. `setpriv --bounding-set -all --inh-caps -all` empties the bounding and inheritable sets and then runs the next program, which therefore starts with no capabilities.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Make the lab folder ~/m24lab/harden if it is not there yet, then work in it
mkdir -p ~/m24lab/harden && cd ~/m24lab/harden
# Write capdecode.py: decodes a hex capability mask (as in /proc/PID/status) into names, or builds a mask from names
cat > capdecode.py <<'EOF'
"""Decode a capability mask (hex, as in /proc/<pid>/status) into names, or build a mask from names.
Numbers 0 to 40 follow the kernel's capability list; check them against capsh --decode."""
import sys
NAMES = ('chown dac_override dac_read_search fowner fsetid kill setgid setuid setpcap linux_immutable '
         'net_bind_service net_broadcast net_admin net_raw ipc_lock ipc_owner sys_module sys_rawio '
         'sys_chroot sys_ptrace sys_pacct sys_admin sys_boot sys_nice sys_resource sys_time '
         'sys_tty_config mknod lease audit_write audit_control setfcap mac_override mac_admin syslog '
         'wake_alarm block_suspend audit_read perfmon bpf checkpoint_restore').split()
def decode(mask):
    return [n for i, n in enumerate(NAMES) if mask >> i & 1]
if sys.argv[1] == 'mask':
    m = sum(1 << NAMES.index(n.lower().removeprefix('cap_')) for n in sys.argv[2:])
    print('%016x' % m)
else:
    caps = decode(int(sys.argv[1], 16))
    print('%d capabilities: %s' % (len(caps), ' '.join(caps) if len(caps) < 20 else ' '.join(caps[:6]) + ' ... ' + ' '.join(caps[-3:])))
EOF
# Decode this shell's effective capabilities (the CapEff line of /proc/self/status)
echo "normal user shell:    $(python3 capdecode.py $(awk '/^CapEff/{print $2}' /proc/self/status))"
# Read the CapEff mask as root inside a new user namespace and keep it in IN
IN=$(unshare -Ur awk '/^CapEff/{print $2}' /proc/self/status)
# Decode it
echo "root in user ns:      $(python3 capdecode.py $IN)"
# The same, after setpriv empties the bounding and inheritable sets (-all), kept in OUT
OUT=$(unshare -Ur setpriv --bounding-set -all --inh-caps -all awk '/^CapEff/{print $2}' /proc/self/status)
# Decode it
echo "after setpriv drop:   $(python3 capdecode.py $OUT)"
# Build the mask for Docker's default capability list and keep it in DOCKER
DOCKER=$(python3 capdecode.py mask CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE NET_RAW SYS_CHROOT MKNOD AUDIT_WRITE SETFCAP)
# Print that mask and decode it again
echo "Docker default list:  $DOCKER -> $(python3 capdecode.py $DOCKER)"
# Decode the same mask with capsh, to compare with capdecode.py
echo "cross-check with capsh: $(capsh --decode=$DOCKER | cut -d= -f2)"
)
```
```text
normal user shell:    0 capabilities: 
root in user ns:      41 capabilities: chown dac_override dac_read_search fowner fsetid kill ... perfmon bpf checkpoint_restore
after setpriv drop:   0 capabilities: 
Docker default list:  00000000a80425fb -> 14 capabilities: chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap
cross-check with capsh: cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

A normal user shell has no effective capabilities. Root in a user namespace has all 41 that this kernel supports, valid only inside its namespaces. After `setpriv` empties the bounding and inheritable sets, nothing is left. Docker's documented default works out to mask `00000000a80425fb`, and `capsh` decodes it to the same 14 names. So that mask is what `CapEff` should show for root in a default Docker container. This course has not run Docker to confirm that; the list comes from the engine's own source code, moby's `defaults.go`.

Capabilities are not abstract. The second block runs the same network command with and without them, then tests a setuid program.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# Print a heading
echo "--- namespace root with its capabilities"
# As root in new user and network namespaces, bring the loopback interface up and show it
unshare -Urn sh -c 'ip link set lo up && ip -brief link show lo'
# Print a heading
echo "--- the same command after dropping every capability"
# Try the same after dropping every capability (|| true: the expected failure must not stop the block)
unshare -Urn setpriv --bounding-set -all --inh-caps -all ip link set lo up 2>&1 || true
# Print a heading
echo "--- a setuid program, without and with no_new_privs"
# Make sudo forget a password you typed recently (asks for none itself)
sudo -k
# Run sudo without prompting (-n); it fails because it would need a password
sudo -n true 2>&1 || true
# The same with no_new_privs set, so setuid sudo cannot gain privileges
setpriv --no-new-privs sudo -n true 2>&1 || true
)
```
```text
--- namespace root with its capabilities
lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP> 
--- the same command after dropping every capability
RTNETLINK answers: Operation not permitted
--- a setuid program, without and with no_new_privs
sudo: a password is required
sudo: The "no new privileges" flag is set, which prevents sudo from running as root.
sudo: If sudo is running in a container, you may need to adjust the container configuration to disable the flag.
```

Namespace root could bring its loopback interface up. With every capability dropped, the kernel refused the same call. The last two lines show the no new privileges flag at work: without the flag, `sudo -n` (`-n` means never prompt) stopped only because a password was required and it was not allowed to ask for one; with the flag set it could not become root at all, password or not, and it said so. The block first runs `sudo -k`, which forgets a sudo password you typed recently (it needs no password itself), so the first `sudo -n` line does not depend on that. If your account has passwordless sudo, that first line prints nothing; the second still shows the flag.

### Privileged containers and no new privileges

A **privileged container** is one started with every safety default removed. Docker's command reference lists what `--privileged` does: it enables all Linux kernel capabilities, disables the default seccomp profile, disables the default AppArmor profile, disables the SELinux process label, grants access to all host devices, and makes `/sys` and the cgroup mounts read-write. It also warns that a privileged container is not a securely sandboxed process and can get a root shell on the host. Against the CVE-2022-0492 escape conditions in Why this matters, a privileged container meets almost every one: it has no seccomp filter and no AppArmor or SELinux profile, and its cgroup mounts are writable. Use specific, documented capability additions instead.

**No new privileges** is a per-process kernel flag (no_new_privs) that stops `execve` from granting any privilege the process did not already have. The kernel documentation says setuid and setgid bits stop changing the user or group, file capabilities stop adding to the permitted set, and the flag is inherited by every child and cannot be turned off. That shuts the classic route from "compromised app user" to "root" through a setuid program, which is exactly what the `sudo` line showed. Docker sets it with `--security-opt no-new-privileges`, Compose with `no-new-privileges:true`.

### Worked example: review run settings

`runcheck.py` reviews a Compose-style file for the settings above. It covers a stated subset of Compose fields and runs nothing. Security options come in two spellings: Docker's command line writes `seccomp=unconfined`, and many Compose files write `seccomp:unconfined`. A checker that matches only one spelling silently passes the other, so `runcheck.py` treats `=` and `:` alike, and it reads the docker socket from both the short (`src:dst`) and long (`source:`) volume forms. It is run against Joe's file and against Jordan Lee's (`jlee`) fix.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# Write runcheck.py: reviews Docker Compose-style service settings for risky runtime options (user, privileged, cap_add, cap_drop, security_opt, read_only, volumes, pid, network_mode, ipc)
cat > runcheck.py <<'EOF'
"""Review Docker Compose-style service settings for risky runtime options. Teaching subset of the
Compose fields: user, privileged, cap_add, cap_drop, security_opt, read_only, volumes, pid,
network_mode, ipc. security_opt may use Compose style (seccomp:unconfined) or Docker CLI style
(seccomp=unconfined); volumes may use short or long syntax. It reads a file and runs nothing."""
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
total = 0
for name, s in doc['services'].items():
    f = []
    if s.get('privileged'): f.append('privileged: all capabilities, no seccomp or AppArmor profile, all devices')
    if str(s.get('user', 'root')).split(':')[0] in ('root', '0'): f.append('runs-as-root: no non-root user set')
    if 'ALL' not in [c.upper() for c in s.get('cap_drop', [])]: f.append('caps-not-dropped: default capability set kept')
    for c in s.get('cap_add', []): f.append('cap-added: %s' % c.upper())
    opts = [str(o) for o in s.get('security_opt', [])]
    norm = [o.replace('=', ':', 1) for o in opts]
    if not set(norm) & {'no-new-privileges', 'no-new-privileges:true'}: f.append('no-new-privileges-unset')
    for o, n in zip(opts, norm):
        if n.endswith(':unconfined') or n == 'label:disable': f.append('profile-disabled: %s' % o)
    if s.get('read_only') is not True: f.append('writable-rootfs')
    for v in s.get('volumes', []):
        src = v.get('source', '') if isinstance(v, dict) else str(v).split(':')[0]
        if src in ('/var/run/docker.sock', '/run/docker.sock'): f.append('docker-socket: %s' % v)
    for k in ('pid', 'network_mode', 'ipc'):
        if s.get(k) == 'host': f.append('host-namespace: %s' % k)
    print('%s: %s' % (name, '%d finding(s)' % len(f) if f else 'no findings'))
    for x in f: print('  - ' + x)
    total += len(f)
sys.exit(1 if total else 0)
EOF
# Write jdoe's FAKE run settings for portal-export
cat > compose-portal.yaml <<'EOF'
# jdoe's FAKE run settings for portal-export, December 2026 (teaching data)
services:
  portal-export:
    image: registry.lab.test/portal/portal-export:1.4.0
    user: "0"
    cap_add: [NET_ADMIN]
    security_opt: ["seccomp:unconfined"]
    volumes: ["./exports:/app/exports"]
EOF
# Write jlee's FAKE fixed settings for portal-export
cat > compose-portal-fixed.yaml <<'EOF'
# jlee's FAKE review fix for portal-export (teaching data)
services:
  portal-export:
    image: registry.lab.test/portal/portal-export@sha256:736cdf5103d1EXAMPLE
    user: "10001:10001"
    read_only: true
    tmpfs: ["/tmp"]
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    volumes: ["./exports:/app/exports"]
EOF
# Review jdoe's settings; if it exits nonzero, print the exit status
python3 runcheck.py compose-portal.yaml || echo "exit $?"
# Review the fixed settings and print exit 0 if they pass
python3 runcheck.py compose-portal-fixed.yaml && echo "exit 0"
)
```
```text
portal-export: 6 finding(s)
  - runs-as-root: no non-root user set
  - caps-not-dropped: default capability set kept
  - cap-added: NET_ADMIN
  - no-new-privileges-unset
  - profile-disabled: seccomp:unconfined
  - writable-rootfs
exit 1
portal-export: no findings
exit 0
```

Joe's file produced six findings and a failing exit code, so a pipeline could block it. Jordan's version runs as user 10001, drops all capabilities, sets no new privileges, makes the root filesystem read-only with a small in-memory `/tmp`, and pins the image by digest (shortened and marked EXAMPLE here). It passes. Notice that NET_ADMIN is simply gone: Jordan asked what route problem it was meant to fix, and the answer was a firewall rule on the host, not something the container should ever change.

### Check your understanding

1. A colleague panics after seeing a long capability list for root inside a user namespace. Explain how much power those capabilities really give over the host.
2. Why did `sudo` refuse to run as root under `setpriv --no-new-privs`, and why is that useful inside a container?
3. A developer adds `--privileged` because a container cannot write a file in `/sys`. Name three things that flag changes besides that one permission.

## Minimal images and runtime controls

### The problem

portal-export's image is built on a full Linux distribution: a shell, a package manager, `curl` and hundreds of other programs it never uses. Its run settings leave the root filesystem writable and turn seccomp off. If an attacker finds a code execution bug in the export code, all of that is waiting for them: a shell to work in, tools to download more tools, a filesystem to persist in, and the full set of system calls to probe the kernel with.

### Minimal images

A **distroless image** is a minimal image that, in the words of Google's distroless project, contains only the application and its runtime dependencies, with no package managers, shells or other programs you would expect in a standard Linux distribution. The project's own stated reasons are better signal-to-noise for vulnerability scanners and less to establish provenance for. There is also a plain attacker's-eye reason, which the next block shows: an exploit that wants a shell finds none.

### Worked example: a root with and without a shell

`mkroot.sh` copies programs, plus the shared libraries `ldd` reports for them, into an empty folder. That folder is a root filesystem, the same thing an image's layers produce. `min` holds only `date`. `full` also holds busybox, a single program that acts as a shell and about 270 other tools. Ubuntu's busybox-static is statically linked, so `ldd` lists no libraries for it and only the binary is copied; a dynamically linked busybox would bring its libraries along. `unshare --root` then runs a command inside each root with new user, PID and mount namespaces: a hand-made container.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# Write mkroot.sh: copies programs and the shared libraries ldd reports into an empty root folder
cat > mkroot.sh <<'EOF'
#!/bin/bash
# mkroot.sh DIR PROGRAM... : copy programs and the shared libraries ldd reports into an empty root.
set -eu
root=$1; shift
rm -rf "$root"; mkdir -p "$root/proc" "$root/tmp"
for b in "$@"; do
  for f in "$b" $(ldd "$b" 2>/dev/null | grep -o '/[^ ]*' || true); do
    mkdir -p "$root$(dirname "$f")"; cp -L "$f" "$root$f"
  done
done
EOF
# Make the root min: only date and its libraries
bash mkroot.sh min /usr/bin/date
# Make the root full: date plus busybox
bash mkroot.sh full /usr/bin/date /usr/bin/busybox
# Give full a shell: sh as a link to busybox
ln -s busybox full/usr/bin/sh
# For each root, print its file count and size in KiB
for r in min full; do echo "$r: $(find $r -type f | wc -l) files, $(du -sk $r | cut -f1) KiB"; done
# Define run: start a command inside a root with new user, PID and mount namespaces (--root), errors shown, never stopping the block
run() { r=$1; shift; unshare -Urpfm --mount-proc=/proc --root="$PWD/$r" "$@" 2>&1 || true; }
# Print a heading
echo "--- min: the app runs"
# Run date in min: print time 0 in UTC
run min /usr/bin/date -u -d @0
# Print a heading
echo "--- min: an attacker who can run commands looks for a shell"
# Look for a shell in min
run min /usr/bin/sh -c id
# Print a heading
echo "--- full: the same attacker"
# Run the shell in full and count the programs busybox offers
run full /usr/bin/sh -c 'echo "shell: yes, $(busybox --list | busybox wc -l) busybox programs"'
)
```
```text
min: 3 files, 2452 KiB
full: 4 files, 4528 KiB
--- min: the app runs
Thu Jan  1 00:00:00 UTC 1970
--- min: an attacker who can run commands looks for a shell
unshare: failed to execute /usr/bin/sh: No such file or directory
--- full: the same attacker
shell: yes, 272 busybox programs
```

The application ran in the minimal root. Asked for a shell, the minimal root had none to give: `/usr/bin/sh` does not exist there. The full root handed the same attacker a shell and 272 programs. Your file sizes will differ with your system's library versions. Minimal is not a cure: the application's own bugs remain, and an interpreted app (Python, Node) brings its interpreter, which an attacker can use. But every program you leave out is one an attacker cannot use.

### Read-only root filesystem

A **read-only root filesystem** is a container setting that mounts the image's filesystem read-only, so the process cannot change its own programs or drop new ones, while specific folders (a `/tmp` in memory, a data volume) stay writable. Docker's reference describes `--read-only` as mounting the root filesystem read-only and prohibiting writes outside the specified volumes. The next block builds the same thing by hand in a mount namespace. `unshare -Urm` makes you root inside a new user namespace with its own mount namespace, and that namespace root is what runs `mount` and `chroot`; outside you are still your ordinary user and the host's mounts are untouched. `mount --bind full full` makes the folder a mount point of its own, and `mount -o remount,ro,bind full` then makes that bind mount read-only, the classic two-step recipe in the mount manual. `chroot full` runs a program with `full` as its root folder, and the tmpfs mounted on `full/tmp` lives in memory.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# In new user and mount namespaces: make full a read-only bind mount, try to write /app.conf in it, mount a 1 MiB tmpfs on full/tmp and write there
unshare -Urm sh -c '
mount --bind full full && mount -o remount,ro,bind full
chroot full /usr/bin/sh -c "echo x > /app.conf" 2>&1 || true
mount -t tmpfs -o size=1m tmpfs full/tmp
chroot full /usr/bin/sh -c "echo x > /tmp/scratch && echo wrote /tmp/scratch on tmpfs"
'
# Count the files left in full/tmp once the namespace (and its tmpfs) is gone
echo "after the namespace ends, full/tmp holds: $(ls full/tmp | wc -l) files"
)
```
```text
/usr/bin/sh: can't create /app.conf: Read-only file system
wrote /tmp/scratch on tmpfs
after the namespace ends, full/tmp holds: 0 files
```

Writing `/app.conf` failed with "Read-only file system." A small tmpfs mounted on `/tmp` accepted the scratch file, and when the namespace ended the tmpfs went with it: `full/tmp` on disk is still empty. That is the pattern: the image is immutable, scratch space is temporary, and anything that must persist goes to a named volume you can review.

### Seccomp

**Seccomp** is a Linux kernel feature that filters the system calls a process may make, returning an error or killing the process for calls the filter forbids. Docker's documentation describes its default profile as an allowlist that denies system calls by default and allows specific ones, disabling around 44 system calls out of more than 300; denied calls fail with "Permission denied." (The default profile returns the error EPERM, which Linux prints as "Operation not permitted", as in the block below.) Its examples include `add_key` (the kernel keyring is not namespaced), `bpf`, and `clone` for creating new namespaces. Docker's guidance is not to change the default profile. Seccomp complements capabilities: capabilities decide which privileged operations are allowed, seccomp decides which kernel entry points can be reached at all, including ones that need no privilege.

The kernel only lets an unprivileged process install a seccomp filter when no new privileges is set, which is why the next block sets it. The block uses a systemd user unit as the runtime, first without a filter and then with a filter that denies `unshare`, the call the CVE-2022-0492 exploit needed. `systemd-run --user` asks your systemd user manager to run the command as a temporary unit, and the `export` line tells it where that manager is. `-p` sets a unit property: `SystemCallFilter=~unshare` denies the listed call (the `~` turns the list into a deny list), and `SystemCallErrorNumber=EPERM` makes a denied call fail with EPERM instead of killing the process. `--wait --pipe` keep the command's output in your terminal, `--same-dir` runs it in the current folder, and `--collect` removes the unit afterward. `grep Seccomp: /proc/self/status` shows the mode: 0 is no seccomp, 2 is filter mode.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# Point systemctl and systemd-run --user at your user session (its runtime folder and message bus)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# Define sc: run a command as a transient service with the given options, output here, unit removed after (--collect), never stopping the block
sc() { systemd-run --user --wait --pipe --same-dir --quiet --collect "$@" 2>&1 || true; }
# Print a heading
echo "--- no filter"
# Show the Seccomp mode and try unshare with no filter
sc --unit=m24-sc1 -p NoNewPrivileges=yes sh -c 'grep Seccomp: /proc/self/status; unshare -Ur id'
# Print a heading
echo "--- unshare blocked by a seccomp filter"
# The same with a seccomp filter that denies unshare (~ = deny list) and makes it fail with EPERM
sc --unit=m24-sc2 -p NoNewPrivileges=yes -p SystemCallFilter=~unshare -p SystemCallErrorNumber=EPERM sh -c 'grep Seccomp: /proc/self/status; unshare -Ur id'
)
```
```text
--- no filter
Seccomp:	0
uid=0(root) gid=0(root) groups=0(root),65534(nogroup)
--- unshare blocked by a seccomp filter
Seccomp:	2
unshare: unshare failed: Operation not permitted
```

Without a filter, `Seccomp: 0` and the process could create a user namespace. With the filter, `Seccomp: 2` (filter mode) and the same `unshare` failed with "Operation not permitted." This shows one step of Unit 42's defense, not the exploit: the cgroup v1 release agent does not exist on this system, which uses cgroup v2. Mandatory access control (AppArmor or SELinux, from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6)) is the other half of that defense and stays on by default unless someone turns it off with `unconfined`.

The picture lines up each setting from this lesson with what its worked example showed it take away.

![Six hardening settings from the lesson and what its worked examples showed each one take away. A non-root user: the attacker starts as that user, not root. Dropping capabilities: after setpriv emptied the sets, ip link set lo up got RTNETLINK answers: Operation not permitted. No new privileges: sudo said the flag prevents it from running as root. A minimal image: the minimal root had no /usr/bin/sh, while the busybox root offered a shell and 272 programs. A read-only root filesystem: writing /app.conf failed with Read-only file system, and the tmpfs scratch file was gone after the namespace ended. A seccomp filter: with SystemCallFilter=~unshare the mode was Seccomp 2 and unshare failed with Operation not permitted. Each removes one thing; a privileged container turns most of them off at once](assets/24-02-settings.svg)

### Check your understanding

4. A colleague thinks the minimal image with no shell is safe from everything. Explain one thing a minimal image doesn't protect against.
5. Why does a read-only root filesystem usually come with a small writable `/tmp`, and why should that `/tmp` not be on disk?
6. Joe set `seccomp:unconfined` after a test failed. What should he have done instead, and what did the seccomp block in this lesson show about the risk?

## Common mistakes

**Using `--privileged` to fix one permission error.** It removes every default at once. Find the one capability or device the workload needs and grant only that.

**Running as root because the base image does.** Set a non-root user in the image and enforce it in the run settings.

**Leaving `unconfined` in place after debugging.** A disabled seccomp or AppArmor profile is exactly the condition that turned CVE-2022-0492 into an escape.

**Mounting the Docker socket into a container.** Docker's documentation says only trusted users should control the daemon; a container holding the socket can start a privileged container of its own.

**Treating a minimal image as complete hardening.** It removes tools, not bugs. Pair it with a non-root user, dropped capabilities and runtime controls.

## Try it

This exercise takes about 25 minutes. Work in `~/m24lab/harden` after the worked examples: the parts reuse `capdecode.py` and `runcheck.py` from there. If that folder or those files are missing (for example in a fresh lab guest), rerun the worked examples' blocks in order from the first one. Every block here is safe to run twice: each one rewrites only its own files. The answers are under Check your answers.

**Part 1: Judge a capability request**

Purpose: turn a capability request into a mask and names, and pick the one to refuse.

Do: a teammate proposes Docker's default set plus `SYS_ADMIN` and `NET_ADMIN`. Run the block. It builds the mask with `capdecode.py`, decodes it, and cross-checks it with `capsh`. Which two capabilities were added, and which one should you refuse first?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# Decode Docker's default list plus SYS_ADMIN and NET_ADMIN
python3 capdecode.py $(python3 capdecode.py mask CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE NET_RAW SYS_CHROOT MKNOD AUDIT_WRITE SETFCAP SYS_ADMIN NET_ADMIN)
# Decode the same mask with capsh, to compare
capsh --decode=$(python3 capdecode.py mask CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE NET_RAW SYS_CHROOT MKNOD AUDIT_WRITE SETFCAP SYS_ADMIN NET_ADMIN)
)
```
```text
16 capabilities: chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_admin net_raw sys_chroot sys_admin mknod audit_write setfcap
0x00000000a82435fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_admin,cap_net_raw,cap_sys_chroot,cap_sys_admin,cap_mknod,cap_audit_write,cap_setfcap
```

Expected: `16 capabilities`, with `net_admin` and `sys_admin` among them, and `capsh` decoding `0x00000000a82435fb` to the same 16 names.

If it differs: a `ValueError` saying a name is not in the list means a capability name was mistyped; copy the block again. `capsh: command not found` means libcap2-bin is missing: the Python line is the part that matters, so read the captured `capsh` line instead.

**Part 2: Test a broad seccomp filter**

Purpose: see how much a whole systemd filter group blocks, not just the call you meant.

Do: run a command that tries to mount a tmpfs in its own namespaces, under a seccomp filter that denies systemd's whole `@mount` group. What happens, and what does it tell you about filter groups?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# Point systemctl and systemd-run --user at your user session (its runtime folder and message bus)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# Under a seccomp filter that denies the @mount group of calls, try to mount a tmpfs inside new user and mount namespaces
systemd-run --user --wait --pipe --same-dir --quiet --collect --unit=m24-sc3 -p NoNewPrivileges=yes -p SystemCallFilter=~@mount -p SystemCallErrorNumber=EPERM sh -c 'unshare -Urm sh -c "mount -t tmpfs tmpfs /mnt && echo mounted"' 2>&1 || true
)
```
```text
unshare: cannot change root filesystem propagation: Operation not permitted
```

Expected: one line, `unshare: cannot change root filesystem propagation: Operation not permitted`, and no `mounted`.

If it differs: `Failed to connect to bus` or a similar systemd error means no systemd user manager is running for you, as in a WSL2 setup without systemd; read the captured output instead. On an Ubuntu VM with the user-namespace restriction on (see Before you start) you get the `uid_map` error instead, which shows the restriction, not the filter. If you see `mounted`, the filter was not applied: check that the `-p SystemCallFilter=~@mount` part was copied.

**Part 3: Review a run file that looks hardened**

Purpose: catch settings that undo the hardening around them.

Do: review a new run file for a research-sync helper that drops capabilities and is read-only, but shares something else. What does `runcheck.py` find?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# Write the FAKE settings proposed for the research-sync helper
cat > compose-research.yaml <<'EOF'
# FAKE run settings for a research-sync helper, proposed for the shared cluster (teaching data)
services:
  research-sync:
    image: registry.lab.test/research/research-sync:2.0
    user: "20001"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pid: host
    volumes: ["/var/run/docker.sock:/var/run/docker.sock", "./data:/data:ro"]
EOF
# Review them; if it exits nonzero, print the exit status
python3 runcheck.py compose-research.yaml || echo "exit $?"
)
```
```text
research-sync: 2 finding(s)
  - docker-socket: /var/run/docker.sock:/var/run/docker.sock
  - host-namespace: pid
exit 1
```

Expected: two findings for research-sync, the Docker socket volume and `host-namespace: pid`, then `exit 1`. Nothing about the user, capabilities, no new privileges or the root filesystem.

If it differs: `No such file or directory` for `runcheck.py` means the worked examples have not been run in this folder; rerun them in order. `ModuleNotFoundError: No module named 'yaml'` means PyYAML (python3-yaml) is missing; installing it needs sudo and internet, so if you can't, read the captured output.

**Part 4: The same risk in the other spelling**

Purpose: check that a review tool catches a disabled profile however it is written, and see why that matters.

Do: run the block. It writes a FAKE run file for research-api that uses Docker CLI-style options (`=` instead of `:`) and lowercase `all`, then reviews it. Which lines are findings, and which settings count as hardening?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/harden
# Write FAKE settings for research-api using Docker CLI-style options
cat > compose-cli-style.yaml <<'EOF'
# FAKE run settings for research-api written with Docker CLI-style options (teaching data)
services:
  research-api:
    image: registry.lab.test/research/research-api:3.1
    user: "10002"
    read_only: true
    cap_drop: [all]
    security_opt: ["no-new-privileges=true", "seccomp=unconfined", "apparmor=unconfined"]
EOF
# Review them; if it exits nonzero, print the exit status
python3 runcheck.py compose-cli-style.yaml || echo "exit $?"
)
```
```text
research-api: 2 finding(s)
  - profile-disabled: seccomp=unconfined
  - profile-disabled: apparmor=unconfined
exit 1
```

Expected: compare the output with the file. The lines to read are the `profile-disabled` findings and the exit code; check whether `no-new-privileges=true` and `cap_drop: [all]` were counted as set.

If it differs: if no `profile-disabled` line appears at all, your `runcheck.py` is an older copy; rerun the worked example that writes it, then this block.

**Part 5: Write the decision**

Purpose: practice the reviewer's written answer, not just the tool run.

Do: Joe asks again for `NET_ADMIN` on portal-export "so the export can fix its routes." No command is needed. In your notes, write a review note of three to five sentences: your yes or no, the rule, the evidence (from Part 1 and the runcheck worked example), the risk, and the narrower alternative.

Expected: a short note with all five pieces. Compare it with the model note under Check your answers.

If it differs: if your note lacks evidence, quote the `cap-added: NET_ADMIN` finding from the worked example and the capabilities manual's description of CAP_NET_ADMIN from this lesson.

## Summary

- Run containers as a non-root user; root in a container is only an ordinary host user if a user namespace maps it that way.
- Drop all capabilities and add back only named needs; refuse CAP_SYS_ADMIN, the "new root."
- A privileged container turns off capability limits, seccomp, AppArmor, SELinux labels and device restrictions together; it is not a sandbox.
- No new privileges stops setuid programs and file capabilities from raising a process's privileges.
- Minimal images remove shells and tools an attacker would use; they do not remove the app's own bugs.
- A read-only root filesystem with a small in-memory `/tmp` keeps the image unchanged and scratch data temporary.
- Seccomp limits which system calls a process can make; seccomp, AppArmor or SELinux, each on its own, blocked the CVE-2022-0492 escape.

### Key terms

- **Privileged container:** a container started with all capabilities and without the default seccomp, AppArmor, SELinux and device restrictions.
- **No new privileges:** a kernel flag (no_new_privs) that stops `execve` from granting a process any privilege it did not already have; it is inherited and cannot be unset.
- **Distroless image:** a minimal image that holds only the application and its runtime dependencies, with no shell or package manager.
- **Read-only root filesystem:** a run setting that mounts a container's image filesystem read-only, leaving only named folders writable.
- **Seccomp:** a Linux kernel feature that filters the system calls a process may make.

## Check your answers

1. **They only apply inside its own namespaces.** The user namespaces manual says a namespace's capabilities only work on resources the namespace governs. Root there could configure its own network namespace, but outside it was still your ordinary user with no capabilities.
2. **No new privileges stops setuid from working.** `sudo` gets its power from the setuid bit, and with the flag set `execve` grants nothing, so it could not become root. Inside a container that means an attacker running as the app user cannot climb to root through a setuid program in the image.
3. **Any three of the documented changes.** All capabilities enabled, the default seccomp profile off, the default AppArmor profile off, the SELinux label off, access to all host devices, and read-write `/sys` and cgroup mounts.
4. **The app's own vulnerabilities.** For example a flaw in the export code still lets an attacker read whatever data the app can read, and an interpreted app ships an interpreter the attacker can drive.
5. **Programs need scratch space, the image should not change.** A tmpfs gives the app somewhere to write temporary files while the image stays immutable, and because it lives in memory it disappears with the container instead of accumulating on disk.
6. **Find the failing call and keep the profile.** He should have found which system call the test needed and allowed only that, or fixed the test. The seccomp block showed that with a filter on, the namespace creation an exploit relied on failed with "Operation not permitted"; `unconfined` gives that back.

**Try it answers.**

1. The run printed 16 capabilities including `net_admin` and `sys_admin`, and `capsh` decoded `0x00000000a82435fb` to the same list. **SYS_ADMIN and NET_ADMIN were added; refuse SYS_ADMIN first.** The capabilities manual calls it the new root, and it covers mounting, which the CVE-2022-0492 exploit needed.
2. The run printed `unshare: cannot change root filesystem propagation: Operation not permitted`. **The filter stopped the `unshare` program before the tmpfs mount was even tried.** The `unshare` system call is not in `@mount`, so the new namespaces were created; but after creating a mount namespace the `unshare` program calls `mount` to set propagation, and `@mount` (which also holds `chroot`, `pivot_root` and `umount`) denies that call. Filter groups are broad; test the real workload under the filter before shipping it.
3. `runcheck.py` flags two things: the Docker socket and `host-namespace: pid`. **Both undo the hardening around them.** With the socket, the helper can ask the daemon to start a privileged container; with the host PID namespace it can see every process on the host. Read-only and dropped capabilities do not compensate.
4. **Both `unconfined` entries are findings, whichever separator is used.** Docker's command line writes `seccomp=unconfined`; Compose files often write `seccomp:unconfined`. Both turn the profile off, so `runcheck.py` treats `=` and `:` alike and also accepts `no-new-privileges=true` and a lowercase `all` as set. A checker that matched only one spelling would pass this file with seccomp and AppArmor off.
5. **Model note: No to NET_ADMIN.** Rule: drop all capabilities and add back only a named need. Evidence: `runcheck.py` flagged `cap-added: NET_ADMIN`, and the capabilities manual says CAP_NET_ADMIN covers interface configuration, firewall rules and routing tables. Risk: a compromised export process could reconfigure networking for everything in its network namespace. Alternative: fix the route on the host or in the network setup, as `jlee` found, keep `cap_drop: [ALL]`, and review again only if someone names the exact operation the container needs.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 24 review). The run files, images and names are made-up teaching data. Docker was not run; its behavior here comes from its documentation.

- Palo Alto Networks Unit 42, Yuval Avrahami, [New Linux Vulnerability CVE-2022-0492 Affecting Cgroups: Can Containers Escape?](https://unit42.paloaltonetworks.com/cve-2022-0492-cgroups/) (March 3, 2022, updated March 7, 2022): the missing CAP_SYS_ADMIN check, the escape conditions, and that seccomp, AppArmor or SELinux protected containers.
- Linux man-pages project, [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) (man-pages 6.19, 2026-02-08): capabilities as units of root's privileges, CAP_SYS_ADMIN as "the new root," CAP_NET_ADMIN and CAP_NET_RAW, and the bounding set.
- Moby project, [DefaultCapabilities in defaults.go](https://github.com/moby/moby/blob/master/daemon/pkg/oci/caps/defaults.go) (master branch, checked November 13, 2026): the primary source for the 14 default capabilities, from the engine's own code.
- Datadog, [Kernel capabilities in Linux should only be granted when necessary](https://docs.datadoghq.com/security/default_rules/3we-9j9-qmk/) (framework cis-docker, control 5.4 on the page as read December 21, 2026): used here only for the advice to drop NET_RAW, which Docker grants by default.
- Docker CLI reference, [docker container run](https://github.com/docker/cli/blob/master/docs/reference/commandline/container_run.md): what `--privileged` enables and disables, its warning, and `--read-only`.
- Docker documentation, [Seccomp security profiles for Docker](https://docs.docker.com/engine/security/seccomp/): the default allowlist profile, about 44 of 300+ system calls disabled, and examples of blocked calls.
- Moby project, [default seccomp profile](https://github.com/moby/profiles/blob/main/seccomp/default.json) (read November 19, 2026): `defaultAction` is `SCMP_ACT_ERRNO` with `defaultErrnoRet` 1, which is EPERM.
- Docker documentation, [Docker Engine security](https://docs.docker.com/engine/security/): only trusted users should be allowed to control the Docker daemon.
- Ubuntu, [Ubuntu 24.04 LTS release notes](https://documentation.ubuntu.com/release-notes/24.04/): the Ubuntu kernel, with AppArmor, restricts unprivileged user namespaces for unprivileged, unconfined programs.
- Linux man-pages project, [mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html): the classic two-step recipe for a read-only bind mount.
- Linux man-pages project, [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html): the `Seccomp:` field, where 2 means filter mode.
- Linux kernel documentation, [No New Privileges Flag](https://docs.kernel.org/userspace-api/no_new_privs.html): what `execve` stops granting, inheritance, and the link to unprivileged seccomp filters.
- GoogleContainerTools, [Distroless container images](https://github.com/GoogleContainerTools/distroless): what distroless images contain and leave out, and the project's reasons.
- systemd, [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html): `NoNewPrivileges=` and the `SystemCallFilter=~@mount` pattern used in this lesson's runtime stand-in.

---

Previous: [How containers isolate](24-01_container-isolation.md) (Lesson 24.1)

[Module 24 overview](00_Module_overview.md)

Next: [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3)
