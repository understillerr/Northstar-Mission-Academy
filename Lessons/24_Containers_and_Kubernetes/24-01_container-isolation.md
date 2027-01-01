# Lesson 24.1: How containers isolate

Module 24: Containers and Kubernetes · about 90 minutes · status: reviewed · facts checked 2026-11-07

## Why this matters

On February 11, 2019, runc maintainer Aleksa Sarai announced CVE-2019-5736 on the oss-security mailing list. The runc program is the small program that Docker, Podman and many other tools use to actually start containers. The flaw let a malicious container overwrite the runc binary on the host and get root-level code execution on the host, with minimal user interaction. The "interaction" was someone running any command as root inside a container, even a command the attacker did not choose, in one of two situations: a new container started from an image the attacker controlled, or attaching with `docker exec` to an existing container the attacker had earlier been able to write to. Arch Linux's advisory lists runc through 1.0-rc6, as used in Docker before 18.09.2, as affected.

Two details from that announcement are the heart of this lesson. First, the attack went from inside a container to the host, which is only possible because a container is not a separate machine: it is an ordinary process on the host's kernel with some walls around it. Second, the maintainer wrote that the default AppArmor policy did not block it, nor did Fedora's default SELinux policy for its moby-engine package, but that it was blocked through "correct use of user namespaces (where the host root is not mapped into the container's user namespace)." Root inside such a container is not root on the host, so it cannot write the root-owned runc binary. Knowing which walls exist, and which were actually turned on, is the difference between "it runs in a container" and "it is contained."

Northstar is about to rely on those walls. After the cloud design review in Module 23, the platform team offered a shared Kubernetes cluster, and Joe Doe (`jdoe`) has packaged portal-export 1.4.0 as a container image. Pat Walsh (`pwalsh`) wants a review before it joins the cluster. This module is that review, and it starts with what a container really is.

## Before you start

- Recall processes and PIDs from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3), services from [Processes and services](../03_Linux_fundamentals/03-04_linux-services.md) (Lesson 3.4) and capabilities from [Hardening Linux](../03_Linux_fundamentals/03-06_linux-hardening.md) (Lesson 3.6).
- Recall network namespaces from [Layers and encapsulation](../04_How_data_moves/04-01_network-layers.md) (Lesson 4.1), hashes and digests from [Encoding, hashing and encryption](../09_Cryptography_and_PKI/09-01_hashing.md) (Lesson 9.1), and registries from [Build and release integrity](../20_Secure_development_and_supply_chain/20-06_build-integrity.md) (Lesson 20.6).
- Work as an ordinary user in WSL2 Ubuntu 24.04, the course's test system. No container runtime is installed or needed: the labs use the same kernel features directly, plus Python 3.12 and its standard library (`unpack.py` needs a tarfile feature added in Python 3.12). Every output below was confirmed in WSL2 Ubuntu 24.04.5 on November 13, 2026, with kernel 6.18.58.1, Python 3.12.3, util-linux 2.39.3, systemd 255.4 and skopeo 1.13.3; the lesson was first run on Kali Rolling. One worked example also uses skopeo; its install line is in that example.
- The labs need unprivileged user namespaces, which WSL2 allows. On an Ubuntu 24.04 VM or desktop (not WSL2), Ubuntu restricts them by default through AppArmor, and every `unshare -r` command (the labs always combine `-U` with `-r`) fails with `unshare: write failed /proc/self/uid_map: Operation not permitted`. To check, run `sysctl kernel.apparmor_restrict_unprivileged_userns`: `1` means restricted (in WSL2 the setting does not exist). It is a system-wide security setting, and this course does not ask you to change it: use WSL2, or read the captured outputs of those blocks. The cgroup blocks also need your systemd user manager (`systemctl --user` must work); without it, read their captured outputs.

Everything here is made up and labeled. The image names point at `registry.lab.test`, which does not exist, and every secret is marked FAKE. The scenario runs December 14 to 18, 2026 (UTC). Pat owns scope and approvals, Jordan Lee (`jlee`) reviews, Joe operates the services and Dana (`dana`) owns the research data.

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain what Linux namespaces and control groups each do, and why together they still do not make a virtual machine.
- Create namespaces and resource limits as an ordinary user and read the evidence the kernel leaves.
- Describe how an image is built from layers, a config and a manifest, and why a deleted file can still ship.
- Choose between a tag and a digest reference, and verify that a pulled manifest matches its digest.

## Namespaces and control groups

### The problem

Joe's description of portal-export says "it runs in its own container, so it can't touch anything else." That sentence hides several separate claims. Can the process see other processes? Can it reach the host's network interfaces? If it runs as root, is that root on the host? Can it use all the memory and starve the database next to it? Each question is answered by a different kernel feature, and each one can be on or off. You cannot review the claim until you can name the features.

### A container is a process

Earlier in the course, in [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), you met a container as an isolated environment that shares the host's kernel. That last part is the important one. There is no second kernel and no virtual hardware. A container is one or more ordinary processes. What makes them a container is how the kernel treats them: what they can see, what they can use and what they are allowed to do. Two Linux features do most of that work, namespaces for seeing and control groups for using. Capabilities, seccomp and security modules, the "allowed to do" part, are the subject of [Hardening containers](24-02_container-hardening.md) (Lesson 24.2).

### Namespaces: what a process can see

A **Linux namespace** wraps one global system resource so that the processes inside it see their own isolated copy. The Linux manual lists eight kinds:

| Namespace | What it isolates |
|---|---|
| user | user and group IDs |
| PID | process IDs |
| network | network devices, stacks, ports |
| mount | mount points |
| UTS | hostname and NIS domain name |
| IPC | System V IPC and POSIX message queues |
| cgroup | the cgroup root directory |
| time | boot and monotonic clocks |

The network namespace is the one you used in Module 4 to build several "hosts" on one machine. The others work the same way. A process in its own PID namespace sees itself as PID 1 and cannot see the host's other processes. A process in its own mount namespace can mount things without changing what the host sees. Every process has a `/proc/<pid>/ns` folder with one link per namespace; two processes are in the same namespace exactly when their links point to the same thing.

The **user namespace** is the special one. It gives a process its own range of user and group IDs, mapped to different IDs outside. The manual says a process that creates a user namespace gets a full set of capabilities in that namespace and none in the parent. Those capabilities work only on resources that the namespace governs. So "root" inside a user namespace can configure its own network namespace, but it cannot change the host's network or read a file that the outside user could not read. That is exactly why the runc maintainer said user namespaces blocked CVE-2019-5736: root in the container was not root on the host.

### Worked example: see the walls

The first block runs three throwaway namespaces with `unshare`, a standard util-linux tool. `-U` makes a user namespace and `-r` maps your user to root inside it. `-p -f --mount-proc` adds a PID namespace with its own `/proc`, and `-n` adds a network namespace. Every command ends with its namespaces; nothing is left behind except one empty file.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Make the lab folder ~/m24lab/isolate if it is not there yet, then work in it
mkdir -p ~/m24lab/isolate && cd ~/m24lab/isolate
# Print your user ID outside any namespace
echo "outside: uid $(id -u)"
# In a new user namespace (-U) with you mapped to root (-r) and a new network namespace (-n): print the uid, the uid map, and make a file
unshare -Urn sh -c 'echo "inside:  uid $(id -u) ($(id -un))"; echo "uid_map:$(tr -s " " < /proc/self/uid_map)"; touch made-inside.txt'
# Show which user owns that file, seen from outside (%u = numeric owner)
stat -c 'made-inside.txt seen from outside: owner %u' made-inside.txt
# Print a heading
echo "--- PID namespace: what ps can see"
# Run ps in a new PID namespace (-p, -f forks first) with its own /proc (--mount-proc): it sees only itself
unshare -Urpf --mount-proc ps -o pid,args
# Print a heading
echo "--- network namespace: what interfaces exist"
# List the network interfaces inside a new network namespace
unshare -Urn ip -brief link
)
```
```text
outside: uid 1000
inside:  uid 0 (root)
uid_map: 0 1000 1
made-inside.txt seen from outside: owner 1000
--- PID namespace: what ps can see
    PID COMMAND
      1 ps -o pid,args
--- network namespace: what interfaces exist
lo               DOWN           00:00:00:00:00:00 <LOOPBACK> 
```

Inside, `id` reports uid 0, but `uid_map` shows the truth: the line `0 1000 1` means "ID 0 inside is ID 1000 outside, for a range of 1." The file created as "root" belongs to your own user (1000) on the host. In the PID namespace, `ps` sees exactly one process, itself, as PID 1. In the network namespace there is only a loopback interface, and it is down.

The second block checks which namespaces such a process really gets. It compares the namespace links of the current shell with those of a process started by `unshare -Urpfn --mount-proc`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/isolate
# Write ns_compare.sh: compares this shell's namespace links with those of a process started by unshare -Urpfn --mount-proc
cat > ns_compare.sh <<'EOF'
#!/bin/bash
# Which namespaces does a process started with unshare -Urpfn --mount-proc share with this shell?
for t in user pid net mnt uts ipc cgroup; do
  out=$(readlink /proc/self/ns/$t)
  in=$(unshare -Urpfn --mount-proc readlink /proc/self/ns/$t)
  if [ "$out" = "$in" ]; then s=shared; else s=new; fi
  printf '%-7s %s\n' "$t" "$s"
done
EOF
# Run the comparison
bash ns_compare.sh
)
```
```text
user    new
pid     new
net     new
mnt     new
uts     shared
ipc     shared
cgroup  shared
```

Four are new: the ones the flags asked for (the mount namespace comes with `--mount-proc`). UTS, IPC and cgroup are still shared with the host because nobody asked for them. A real runtime turns on more of these by default, but the lesson is the same: isolation is a list of switches, and a review has to check which switches are on.

One switch is off more often than people expect. A Docker daemon running as root does not put containers in a user namespace unless you configure it to (Docker's name for the option is userns-remap). Docker's rootless mode is a different feature: it runs the daemon itself, and its containers, without root. This course does not run Docker; the next two results are a dated observation. On a default Docker Desktop install on Windows, checked on November 12, 2026, `docker info --format '{{json .SecurityOptions}}'` listed `name=seccomp,profile=builtin` and `name=cgroupns` and no user namespace entry, and `docker run --rm alpine cat /proc/self/uid_map` printed `0 0 4294967295`. That map is the identity map: uid 0 in the container is uid 0 on the Docker host, which for Docker Desktop is its own Linux VM. Compare it with the map your first block printed.

### Control groups: what a process can use

A **control group (cgroup)** is a kernel mechanism that organizes processes into a hierarchy and limits and accounts for the resources each group uses. Namespaces change what a process sees; they do nothing to stop it from using all the memory. That is the job of cgroups. Ubuntu 24.04, under WSL2 or in a VM, uses cgroup version 2, where every process belongs to exactly one cgroup and each group is a folder under `/sys/fs/cgroup` with files for each controller. Three matter most here:

- `memory.max` is a hard memory limit. The kernel documentation says that if the group reaches it and memory cannot be reclaimed, the OOM (out of memory) killer runs inside the group.
- `pids.max` limits the number of processes and threads. A `fork` (the system call that starts a child process as a copy of its parent) that would go over it fails with `EAGAIN`, the kernel's error number for "try again", and `pids.events` counts how often the limit was hit.
- `cpu.max` holds two numbers, `$MAX $PERIOD` in microseconds: the group may use up to MAX of CPU time in each PERIOD.

Container runtimes create one cgroup per container and write these files for you. Here you will ask systemd to do it. `systemd-run --user` starts a command in a new unit under your own user manager. With `--scope` it runs the command in the foreground, in your terminal, inside a new scope unit (a unit that groups processes systemd did not start itself); `--unit` names that unit, `--quiet` hides systemd's own messages, and each `-p` sets one property, such as a limit. On Ubuntu 24.04 under WSL2, the test system, the cpu, memory and pids controllers are delegated to your user manager: systemd has handed them over so your own manager can set those limits for your units, and no root is needed. The Kali first run had the same three. The two `export` lines tell it where your user manager is; a normal desktop login already has them set.

### Worked example: hit the limits

The third block starts two short-lived scopes. The first only prints its own cgroup and limit files. The second runs `pids.py`, which tries to start 30 child processes under a limit of 10. In `limits.sh`, `/proc/self/cgroup` holds one line of the form `0::/path`, `cut -d: -f3` keeps the path, and `${d#/sys/fs/cgroup}` prints `d` without that leading folder. In `pids.py`, `os.fork()` returns 0 in the child, which sleeps and leaves with `os._exit`, and the child's PID in the parent. At the end the parent sends each child signal 9 with `os.kill` and collects it with `os.waitpid`, so nothing is left running.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/isolate
# Point systemctl and systemd-run --user at your user session (its runtime folder and message bus)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# Write limits.sh: finds its own cgroup and prints its memory.max, pids.max and cpu.max
cat > limits.sh <<'EOF'
d=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
echo "cgroup: ${d#/sys/fs/cgroup}"
for f in memory.max pids.max cpu.max; do echo "$f: $(cat $d/$f)"; done
EOF
# Run limits.sh in a new scope unit named m24-limits, each -p setting a limit: 64 MiB memory, 10 tasks, 20% of one CPU
systemd-run --user --scope --quiet --unit=m24-limits -p MemoryMax=64M -p TasksMax=10 -p CPUQuota=20% bash limits.sh
# Write pids.py: tries to start 30 child processes, reports how many the cgroup allowed, and cleans up
cat > pids.py <<'EOF'
"""Try to start 30 child processes, then report what the cgroup allowed and clean up."""
import os, time
kids = []
for i in range(30):
    try:
        pid = os.fork()
    except OSError as e:
        print('fork %d failed: %s' % (i + 1, e))
        break
    if pid == 0:
        time.sleep(5)
        os._exit(0)
    kids.append(pid)
print('children started:', len(kids))
d = '/sys/fs/cgroup' + open('/proc/self/cgroup').read().split(':', 2)[2].strip()
print('pids.current:', open(d + '/pids.current').read().strip())
print('pids.events:', open(d + '/pids.events').read().strip())
for k in kids:
    os.kill(k, 9)
    os.waitpid(k, 0)
EOF
# Run pids.py in a scope limited to 10 tasks
systemd-run --user --scope --quiet --unit=m24-pids -p TasksMax=10 python3 pids.py
)
```
```text
cgroup: /user.slice/user-1000.slice/user@1000.service/app.slice/m24-limits.scope
memory.max: 67108864
pids.max: 10
cpu.max: 20000 100000
fork 10 failed: [Errno 11] Resource temporarily unavailable
children started: 9
pids.current: 10
pids.events: max 1
```

`MemoryMax=64M` became `67108864` bytes (64 x 1024 x 1024) and `CPUQuota=20%` became `20000 100000`: 20 ms of CPU time in every 100 ms. In the second scope the tenth `fork` failed with errno 11, the `EAGAIN` the kernel documentation describes. Only 9 children started because the Python process itself is the tenth task. `pids.events` counted one time the limit was hit. A fork bomb in a container with a pids limit stops here instead of taking the host down.

The fourth block runs `mem.py`, which grabs memory in 16 MiB steps, as a unit with a 64 MiB limit and no swap. This time there is no `--scope`: systemd starts `mem.py` as a service unit and records how it ended. `--wait` makes `systemd-run` wait for the unit to finish and return a nonzero status if it failed, `--pipe` connects the program's output to your terminal, and `--same-dir` starts it in the current folder. `MemorySwapMax=0` sets `memory.swap.max` to 0, so the kernel cannot move the group's memory out to swap (disk space used as overflow memory) instead of enforcing the limit. `&& rc=0 || rc=$?` saves the exit status without letting `set -e` stop the block, and `systemctl --user reset-failed` clears the failed unit so you can run the block again.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/isolate
# Point systemctl and systemd-run --user at your user session (its runtime folder and message bus)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# Clear a failed m24-mem unit left from an earlier run (no error if there is none)
systemctl --user reset-failed m24-mem.service 2>/dev/null || true
# Write mem.py: holds memory in 16 MiB steps, up to 256 MiB, printing after each step
cat > mem.py <<'EOF'
"""Hold memory in 16 MiB steps, up to 256 MiB, printing after each step."""
held = []
for i in range(16):
    held.append(bytearray(16 * 1024 * 1024))
    print('held %d MiB' % (16 * len(held)), flush=True)
print('finished without being stopped')
EOF
# Run mem.py as a service capped at 64 MiB with no swap; --wait returns its result, --pipe shows its output, --same-dir runs it here; the rc part keeps the exit status
systemd-run --user --wait --pipe --same-dir --quiet --unit=m24-mem -p MemoryMax=64M -p MemorySwapMax=0 python3 mem.py && rc=0 || rc=$?
# Print the saved exit status
echo "systemd-run exit status: $rc"
# Print the unit's Result property (-p Result --value prints the value only)
echo "unit result: $(systemctl --user show m24-mem.service -p Result --value)"
# Clear the failed unit so the block can run again
systemctl --user reset-failed m24-mem.service
)
```
```text
held 16 MiB
held 32 MiB
held 48 MiB
systemd-run exit status: 1
unit result: oom-kill
```

The program printed 48 MiB and then died before reaching 64. The limit counts everything in the group, including the Python interpreter itself, so the fourth step pushed it over. The result, as systemd recorded it, was `oom-kill`: the kernel's OOM killer ended the process inside its cgroup. The rest of the system never noticed.

The picture puts the walls from the worked examples in one place: the namespaces the process got, its uid map and its cgroup's limit files.

![What the worked examples switched on for one process. Namespaces: compared with the shell, a process started by unshare -Urpfn --mount-proc got new user, pid, net and mnt namespaces, while uts, ipc and cgroup stayed shared with the host because nobody asked for them. In the user namespace, uid_map 0 1000 1 maps root inside to uid 1000 outside, so the file made inside belongs to uid 1000 on the host. Control group: systemd-run wrote memory.max 67108864 for MemoryMax=64M, pids.max 10 for TasksMax=10 and cpu.max 20000 100000 for CPUQuota=20%. Every process still runs on the one host kernel](assets/24-01-walls.svg)

### What namespaces and cgroups do not give you

Put together, these features look like a small machine, and that is the trap. Every container on a host shares one kernel. A kernel bug reachable from inside a container, or a runtime bug like CVE-2019-5736, can break every wall at once. A virtual machine has its own kernel on top of a hypervisor, a much smaller shared surface. Containers are a strong packaging and resource tool and a useful layer of isolation, but on a shared cluster the review still has to ask what the process runs as and what it can reach. You will do that in [Kubernetes objects and access](24-03_kubernetes-basics.md) (Lesson 24.3).

### Check your understanding

1. In the second block, `uts` was shared. Which `unshare` flag would give the process its own hostname, and why might a runtime want that?
2. A classmate is puzzled that `pids.py` started only 9 children under a limit of 10. Explain where the tenth task went.
3. Using the first block's output, explain in two sentences why root inside a user namespace could not overwrite a host file that your own user cannot write.

## Images, layers and registries

### The problem

Joe's build script copies the app, copies a `.env` file with the database password so the tests can run, then deletes the `.env` file in a later step. "It's deleted, it's not in the image," he says. His deployment file also says `portal-export:1.4.0`. Both statements assume that an image is one fixed bundle of files. It is not, and both assumptions are wrong in ways a reviewer must catch.

### What an image is

A **container image** is a packaged root filesystem plus the settings to run it, stored as a stack of layers, a config and a manifest. The Open Container Initiative (OCI) image specification defines the format that Docker, Podman and Kubernetes registries share.

An **image layer** is a tar archive (one file that bundles many files with their names, sizes and permissions) of filesystem changes: files added or changed, in full. Layers are applied in order, base first, and each one sits on top of the ones below. A layer can never edit a lower layer. To delete something, a later layer adds a **whiteout file**: an empty file whose name is `.wh.` plus the name of the deleted path. When the layers are applied, `.wh..env` hides `.env` from the result. A directory can also be hidden all at once with an opaque whiteout, a file named `.wh..wh..opq` inside it. Hidden is the word that matters. The lower layer, with the original file in it, is still part of the image.

The **image manifest** is a small JSON document that lists the image's config and its layers by digest, base layer first. The config holds the run settings, such as the user to run as and the command, and the list of layer digests (the specification calls them diff_ids: digests of the uncompressed layers, which equal the manifest's layer digests here only because `build.py` does not compress). Everything is stored by its sha256 digest, the same idea as the hashes in Module 9. Change one byte in any layer and that layer's digest changes, which changes the manifest, which changes the manifest's digest. So the manifest digest names one exact image.

### Worked example: build an image by hand

`build.py` writes an image in the OCI image layout: a folder with `oci-layout`, `index.json` and `blobs/sha256/<digest>` files. The tar files are made deterministic (fixed times and owners) so you get the same digests every time. It is a teaching tool, not a container build tool, and it runs nothing. The spec builds portal-export 1.4.0 the way Joe's script did: base files, then the app plus `.env`, then a cleanup layer.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Make the lab folder ~/m24lab/images if it is not there yet, then work in it
mkdir -p ~/m24lab/images && cd ~/m24lab/images
# Write build.py: builds a small OCI image layout from a JSON spec (deterministic tar layers, sha256 digests, config, manifest, index.json); it runs nothing
cat > build.py <<'EOF'
"""Build a small OCI image layout from a JSON spec. Teaching tool: uncompressed tar layers made
deterministic (mtime 0, owner 0:0, sorted), sha256 digests, an image config, a manifest and an
index.json. It is not a container build tool and it runs nothing."""
import hashlib, io, json, os, sys, tarfile
spec = json.load(open(sys.argv[1]))
out = sys.argv[2]
blobs = os.path.join(out, 'blobs', 'sha256')
os.makedirs(blobs, exist_ok=True)
def put(data):
    h = hashlib.sha256(data).hexdigest()
    with open(os.path.join(blobs, h), 'wb') as f:
        f.write(data)
    return 'sha256:' + h, len(data)
def layer_tar(files):
    buf, dirs = io.BytesIO(), set()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as t:
        for path in sorted(files):
            parts = path.split('/')[:-1]
            for i in range(1, len(parts) + 1):
                d = '/'.join(parts[:i])
                if d not in dirs:
                    dirs.add(d)
                    ti = tarfile.TarInfo(d)
                    ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                    t.addfile(ti)
            data = files[path].encode()
            ti = tarfile.TarInfo(path)
            ti.size, ti.mode = len(data), 0o644
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()
layers = []
for L in spec['layers']:
    d, n = put(layer_tar(L['files']))
    layers.append({'mediaType': 'application/vnd.oci.image.layer.v1.tar', 'digest': d, 'size': n})
config = {'architecture': 'amd64', 'os': 'linux', 'config': spec['config'],
          'rootfs': {'type': 'layers', 'diff_ids': [l['digest'] for l in layers]},
          'history': [{'created_by': L['note']} for L in spec['layers']]}
cd, cn = put(json.dumps(config, sort_keys=True, indent=1).encode())
manifest = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json',
            'config': {'mediaType': 'application/vnd.oci.image.config.v1+json', 'digest': cd, 'size': cn},
            'layers': layers}
md, mn = put(json.dumps(manifest, sort_keys=True, indent=1).encode())
index = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
         'manifests': [{'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': md, 'size': mn,
                        'annotations': {'org.opencontainers.image.ref.name': spec['tag']}}]}
json.dump({'imageLayoutVersion': '1.0.0'}, open(os.path.join(out, 'oci-layout'), 'w'))
json.dump(index, open(os.path.join(out, 'index.json'), 'w'), indent=1)
print('image %s:%s' % (spec['name'], spec['tag']))
print('manifest %s... (%d bytes)' % (md[:19], mn))
print('config   %s... (%d bytes)' % (cd[:19], cn))
for i, (L, l) in enumerate(zip(spec['layers'], layers)):
    print('layer %d  %s... %5d bytes  %s' % (i, l['digest'][:19], l['size'], L['note']))
EOF
# Write portal-1.4.0.json: the spec of a FAKE teaching image for the portal's export job
cat > portal-1.4.0.json <<'EOF'
{"_note": "FAKE teaching image for Northstar's portal-export. Never pushed anywhere real.",
 "name": "registry.lab.test/portal/portal-export", "tag": "1.4.0",
 "config": {"User": "10001", "Cmd": ["python3", "/app/export.py"], "Env": ["PORTAL_MODE=export"]},
 "layers": [
  {"note": "base: minimal OS files",
   "files": {"etc/os-release": "NAME=\"Northstar teaching base (FAKE)\"\n",
             "etc/passwd": "root:x:0:0:root:/root:/bin/sh\nportal:x:10001:10001::/app:/sbin/nologin\n"}},
  {"note": "app: add portal-export and its settings",
   "files": {"app/export.py": "print('portal-export 1.4.0 (FAKE)')\n",
             "app/.env": "DB_PASSWORD=FAKE-portal-db-pass-0000\n"}},
  {"note": "cleanup: remove app/.env",
   "files": {"app/.wh..env": "", "app/VERSION": "1.4.0\n"}}]}
EOF
# Remove any old layout, then build the image into oci/portal-1.4.0
rm -rf oci && python3 build.py portal-1.4.0.json oci/portal-1.4.0
)
```
```text
image registry.lab.test/portal/portal-export:1.4.0
manifest sha256:736cdf5103d1... (792 bytes)
config   sha256:f9de5dd5fe33... (648 bytes)
layer 0  sha256:0788f9cef304... 10240 bytes  base: minimal OS files
layer 1  sha256:9c19c4a62e40... 10240 bytes  app: add portal-export and its settings
layer 2  sha256:cb6295c8c6b5... 10240 bytes  cleanup: remove app/.env
```

Each layer is 10,240 bytes because tar pads every archive to 10 KiB records; the files themselves are tiny. Now apply the layers the way a runtime does and list the result, then look inside each layer.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/images
# Write unpack.py: applies an image's layers in order to make its root filesystem, honoring whiteouts; runs nothing from the image
cat > unpack.py <<'EOF'
"""Apply an OCI image's layers in order to build its root filesystem. Teaching subset: regular
files and directories, per-entry .wh. whiteouts and .wh..wh..opq opaque whiteouts. No symlinks,
hard links, devices or ownership. Runs nothing from the image."""
import json, os, shutil, sys, tarfile
lay, root = sys.argv[1], sys.argv[2]
def blob(d): return os.path.join(lay, 'blobs', 'sha256', d.split(':', 1)[1])
def remove(p):
    if os.path.isdir(p): shutil.rmtree(p)
    elif os.path.exists(p): os.remove(p)
idx = json.load(open(os.path.join(lay, 'index.json')))
man = json.load(open(blob(idx['manifests'][0]['digest'])))
if os.path.exists(root): shutil.rmtree(root)
os.makedirs(root)
for n, L in enumerate(man['layers']):
    with tarfile.open(blob(L['digest'])) as t:
        members = t.getmembers()
        for m in members:
            d, b = os.path.split(m.name)
            if b == '.wh..wh..opq':
                target = os.path.join(root, d)
                if os.path.isdir(target):
                    for c in os.listdir(target): remove(os.path.join(target, c))
                print('layer %d: opaque whiteout clears %s/' % (n, d))
        for m in members:
            d, b = os.path.split(m.name)
            if b == '.wh..wh..opq':
                continue
            if b.startswith('.wh.'):
                remove(os.path.join(root, d, b[4:]))
                print('layer %d: whiteout removes %s' % (n, os.path.join(d, b[4:])))
                continue
            t.extract(m, root, filter='data')
print('root filesystem:')
for dp, dn, fn in os.walk(root):
    dn.sort()
    for f in sorted(fn):
        p = os.path.join(dp, f)
        print('  %-16s %3d bytes' % (os.path.relpath(p, root), os.path.getsize(p)))
EOF
# Write layers.py: lists every layer's entries, then shows what each layer holds for one path
cat > layers.py <<'EOF'
"""List every layer's entries, then search all layers for one path and print what each layer holds."""
import json, os, sys, tarfile
lay, want = sys.argv[1], sys.argv[2]
def blob(d): return os.path.join(lay, 'blobs', 'sha256', d.split(':', 1)[1])
idx = json.load(open(os.path.join(lay, 'index.json')))
man = json.load(open(blob(idx['manifests'][0]['digest'])))
found = []
for n, L in enumerate(man['layers']):
    with tarfile.open(blob(L['digest'])) as t:
        files = [m.name for m in t.getmembers() if m.isfile()]
        print('layer %d: %s' % (n, ', '.join(files)))
        if want in files:
            found.append((n, t.extractfile(want).read().decode().strip()))
for n, text in found:
    print('%s is still inside layer %d: %s' % (want, n, text))
if not found:
    print('%s is in no layer' % want)
EOF
# Unpack the image into the folder rootfs-portal
python3 unpack.py oci/portal-1.4.0 rootfs-portal
# Show every layer, and what each holds for app/.env
python3 layers.py oci/portal-1.4.0 app/.env
)
```
```text
layer 2: whiteout removes app/.env
root filesystem:
  app/VERSION        6 bytes
  app/export.py     36 bytes
  etc/os-release    38 bytes
  etc/passwd        71 bytes
layer 0: etc/os-release, etc/passwd
layer 1: app/.env, app/export.py
layer 2: app/.wh..env, app/VERSION
app/.env is still inside layer 1: DB_PASSWORD=FAKE-portal-db-pass-0000
```

The finished root filesystem has no `app/.env`: the whiteout in layer 2 removed it. But layer 1 is still in the image, unchanged, and anyone who can pull the image can read it, with any tar tool. The fix is not another layer. The secret must never be written into any layer: pass it at run time from a secret store, or use a build feature made for build-time secrets ([Secrets in code and pipelines](../20_Secure_development_and_supply_chain/20-05_secrets-in-code.md) (Lesson 20.5) covers the habits), and rotate a password that has already shipped.

`unpack.py` follows the OCI layer specification for these images, with one shortcut you should know about. The specification says a whiteout applies only to lower layers: it never hides a file from its own layer. `unpack.py` applies a layer's opaque whiteouts before it extracts anything from that layer, so that rule holds for them. It applies ordinary whiteouts in archive order, which works here only because `build.py` sorts entries and a `.wh.` name sorts before sibling names that start with a letter or digit; a real unpacker must not depend on that order. `t.extract(m, root, filter='data')` uses the tarfile extraction filter added in Python 3.12, which refuses dangerous entries such as links that point outside `root`; an older Python without that security backport rejects the `filter` argument.

### Worked example: check the layout with skopeo

`build.py`, `unpack.py` and `layers.py` are teaching scripts, and they agree with each other because they were written together. The skopeo tool is a real image tool: it inspects images and copies them between registries and local folders, with no daemon and no root, and it does not run containers. Here it only touches local folders. Install it once; it is an ordinary Ubuntu package. The test system already had skopeo 1.13.3+ds1-2ubuntu0.24.04.3. If you can't install it, the block below prints `skopeo is not installed: run the install line above, then run this block again` and stops without an error, and you read its captured output instead.

This line changes the system, needs internet access and your sudo password, and is for WSL2 or the lab guest only:

**Linux**
```
# Install skopeo
sudo apt install skopeo
```

`oci:oci/portal-1.4.0:1.4.0` means the OCI layout in the folder `oci/portal-1.4.0`, image tag `1.4.0`. `dir:copy` is a plain folder that receives the manifest and the blobs.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so grep and sed match the [0-9a-f] ranges byte by byte and any messages stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/images
# If skopeo is not installed, say so and end the block without an error
command -v skopeo > /dev/null || { echo "skopeo is not installed: run the install line above, then run this block again"; exit 0; }
# Print skopeo's version
skopeo --version
# Print a heading
echo "--- what skopeo reads from the layout build.py wrote"
# Read the layout build.py wrote and print its manifest digest, platform, layer count and env (the format runs over two lines)
skopeo inspect --format 'digest   {{.Digest}}
platform {{.Os}}/{{.Architecture}}, {{len .Layers}} layers, env {{.Env}}' oci:oci/portal-1.4.0:1.4.0
# Print a heading
echo "--- copy the image into a plain folder; skopeo hashes every blob on the way"
# Copy the image into the plain folder copy/ (skopeo hashes every blob), showing the first 40 characters of each output line
rm -rf copy && skopeo copy oci:oci/portal-1.4.0:1.4.0 dir:copy 2>&1 | cut -c1-40
# Print the first 12 hex characters of the copied manifest's SHA-256
echo "manifest in the copy: sha256:$(sha256sum copy/manifest.json | cut -c1-12)..."
# Print a heading
echo "--- change four bytes inside layer 1 of a second layout and try again"
# Start fresh: copy the layout to bad
rm -rf bad bad-copy && cp -r oci/portal-1.4.0 bad
# Change four bytes inside layer 1 of bad, keeping the blob's old file name
python3 - <<'EOF'
import json
m = json.load(open('bad/index.json'))['manifests'][0]['digest'][7:]
layer = json.load(open('bad/blobs/sha256/' + m))['layers'][1]['digest'][7:]
path = 'bad/blobs/sha256/' + layer
data = open(path, 'rb').read().replace(b'FAKE-portal-db-pass-0000', b'EVIL-portal-db-pass-0000')
open(path, 'wb').write(data)
print('layer 1 changed; its file is still named %s...' % layer[:12])
EOF
# Inspect the tampered layout: this reads only the manifest and config
skopeo inspect --format 'inspect still answers: {{.Digest}}' oci:bad:1.4.0 | cut -c1-42
# Try to copy it: keep only the "Digest did not match" message, digests shortened to 12 hex characters (|| true: no match must not stop the block)
skopeo copy oci:bad:1.4.0 dir:bad-copy 2>&1 | grep -o 'Digest did not match.*' | sed -E 's/(sha256:[0-9a-f]{12})[0-9a-f]+/\1.../g; s/"$//' || true
# Count manifest.json files in bad-copy (none if the copy stopped)
echo "manifest.json files in bad-copy: $(ls bad-copy 2> /dev/null | grep -c manifest.json || true)"
)
```
```text
skopeo version 1.13.3
--- what skopeo reads from the layout build.py wrote
digest   sha256:736cdf5103d16db7df799ea4e64a4b4f718e51f9fb2cb15f6ae96e031f24e4ca
platform linux/amd64, 3 layers, env [PORTAL_MODE=export]
--- copy the image into a plain folder; skopeo hashes every blob on the way
Getting image source signatures
Copying blob sha256:0788f9cef30427d904e0
Copying blob sha256:9c19c4a62e40bfc7d107
Copying blob sha256:cb6295c8c6b5b28b1038
Copying config sha256:f9de5dd5fe33269b26
Writing manifest to image destination
manifest in the copy: sha256:736cdf5103d1...
--- change four bytes inside layer 1 of a second layout and try again
layer 1 changed; its file is still named 9c19c4a62e40...
inspect still answers: sha256:736cdf5103d1
Digest did not match, expected sha256:9c19c4a62e40..., got sha256:11791b0f9b73...
manifest.json files in bad-copy: 0
```

The skopeo tool accepted the hand-built layout and reported the manifest digest that `build.py` printed, `sha256:736cdf5103d1...`. The copy carries the same manifest byte for byte: its hash is that digest. `Getting image source signatures` is skopeo looking for signatures stored with the image; this layout has none.

The second half is the point of content addressing. After four bytes changed inside layer 1, the file kept its old name and `skopeo inspect` still answered, because this inspect needed only the manifest and the config. `skopeo copy` reads every blob, hashes it and compares the result with the name it was asked for, so it stopped at `Digest did not match` and wrote no manifest. A digest protects you only when something recomputes it. Tools that pull or copy images do.

### Tags, digests and registries

Images are stored and served by a registry, the container version of the artifact registry from Module 20. The OCI distribution specification lets a client fetch a manifest by one of two references. A digest is the hash of the manifest's content. An **image tag** is a human-readable name, such as `1.4.0` or `latest`, that points to a manifest. The specification describes a tag as a pointer, and nothing stops the pointer from moving: a push of a new manifest with the same tag replaces it.

That is the second problem with Joe's deployment file. `portal-export:1.4.0` means "whatever 1.4.0 points to when the node pulls it." A digest reference means one exact image, and the specification tells clients to check that the returned manifest really hashes to the digest they asked for.

### Worked example: watch a tag move

`registry.py` is a FAKE registry with one route, `GET /v2/portal/portal-export/manifests/<reference>`, on 127.0.0.1:24100 only. `push.py` copies an image's blobs into its store and points the tag at the new manifest. `pull.py` fetches a manifest, hashes it and, for a digest reference, refuses a body whose hash does not match. The block pushes 1.4.0, rebuilds it with one extra file and pushes it again under the same tag. `python3 registry.py store 24100 ... &` starts the registry in the background and `RPID=$!` saves its process ID. The `for` loop then tries up to 50 times, 0.1 seconds apart, to open a connection to the port (`exec 3<>/dev/tcp/127.0.0.1/24100` is a bash feature that opens a TCP connection as file descriptor 3) and stops as soon as one works. `ProxyHandler({})` makes `pull.py` ignore any proxy settings, so it always talks to 127.0.0.1 directly. At the end, `kill $RPID` stops the registry and `wait` collects it.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/images
# Write registry.py: a tiny FAKE registry on 127.0.0.1 that serves manifests by tag or digest (no auth, no HTTP uploads)
cat > registry.py <<'EOF'
"""A tiny FAKE registry for teaching, on 127.0.0.1 only. Serves
GET /v2/portal/portal-export/manifests/<tag or digest> from STORE/tags.json and STORE/blobs.
No authentication, no uploads over HTTP, nothing else from the distribution spec."""
import http.server, json, os, sys
store, port = sys.argv[1], int(sys.argv[2])
PREFIX = '/v2/portal/portal-export/manifests/'
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ref = self.path[len(PREFIX):] if self.path.startswith(PREFIX) else None
        if ref and not ref.startswith('sha256:'):
            ref = json.load(open(os.path.join(store, 'tags.json'))).get(ref)
        p = os.path.join(store, 'blobs', 'sha256', ref.split(':', 1)[1]) if ref and ':' in ref else None
        if not p or not os.path.exists(p):
            self.send_response(404); self.end_headers(); return
        body = open(p, 'rb').read()
        self.send_response(200)
        self.send_header('Content-Type', 'application/vnd.oci.image.manifest.v1+json')
        self.send_header('Docker-Content-Digest', ref)
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()
EOF
# Write push.py: copies a layout's blobs into the registry store and points its tag at the new manifest
cat > push.py <<'EOF'
"""Copy an OCI layout's blobs into the fake registry store and point its tag at the new manifest."""
import json, os, shutil, sys
lay, store = sys.argv[1], sys.argv[2]
os.makedirs(os.path.join(store, 'blobs', 'sha256'), exist_ok=True)
for b in os.listdir(os.path.join(lay, 'blobs', 'sha256')):
    shutil.copy(os.path.join(lay, 'blobs', 'sha256', b), os.path.join(store, 'blobs', 'sha256', b))
m = json.load(open(os.path.join(lay, 'index.json')))['manifests'][0]
tag = m['annotations']['org.opencontainers.image.ref.name']
tp = os.path.join(store, 'tags.json')
tags = json.load(open(tp)) if os.path.exists(tp) else {}
old, tags[tag] = tags.get(tag), m['digest']
json.dump(tags, open(tp, 'w'), indent=1)
print('pushed tag %s -> %s...%s' % (tag, m['digest'][:19], '' if not old else ' (was %s...)' % old[:19]))
EOF
# Write pull.py: fetches a manifest by tag or digest and checks the body's SHA-256
cat > pull.py <<'EOF'
"""Fetch a manifest from the fake registry by tag or digest and check the body's sha256."""
import hashlib, sys, urllib.request
base, ref = sys.argv[1], sys.argv[2]
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
body = op.open('%s/v2/portal/portal-export/manifests/%s' % (base, ref)).read()
got = 'sha256:' + hashlib.sha256(body).hexdigest()
if ref.startswith('sha256:') and got != ref:
    sys.exit('REFUSED %s: body hashes to %s...' % (ref[:19], got[:19]))
print('%-26s -> %s...' % (ref if len(ref) < 27 else ref[:19] + '...', got[:19]))
EOF
# Start with an empty store and push the image into it
rm -rf store && python3 push.py oci/portal-1.4.0 store
# Start the registry on port 24100 in the background (&), its output to registry.log
python3 registry.py store 24100 > registry.log 2>&1 &
# Keep its process ID in RPID
RPID=$!
# Wait up to 50 x 0.1 s until the port accepts a connection
for i in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/24100) 2>/dev/null && break; sleep 0.1; done
# Keep the registry address in R
R=http://127.0.0.1:24100
# Pull tag 1.4.0
python3 pull.py $R 1.4.0
# Keep the first build's manifest digest in FIRST
FIRST=$(python3 -c "import json; print(json.load(open('oci/portal-1.4.0/index.json'))['manifests'][0]['digest'])")
# Write portal-1.4.0-rebuilt.json: the same spec with a hotfix file added to the app layer
python3 - <<'EOF'
import json
s = json.load(open('portal-1.4.0.json'))
s['layers'][2]['files']['app/hotfix.txt'] = 'NS-430 FAKE hotfix\n'
json.dump(s, open('portal-1.4.0-rebuilt.json', 'w'), indent=1)
EOF
# Build the rebuilt image and show the first two lines
python3 build.py portal-1.4.0-rebuilt.json oci/portal-1.4.0-rebuilt | head -2
# Push it: tag 1.4.0 now points at the new manifest
python3 push.py oci/portal-1.4.0-rebuilt store
# Pull by tag again
python3 pull.py $R 1.4.0
# Pull by the first digest
python3 pull.py $R "$FIRST"
# Stop the registry and wait for it to exit
kill $RPID; wait $RPID 2>/dev/null || true
)
```
```text
pushed tag 1.4.0 -> sha256:736cdf5103d1...
1.4.0                      -> sha256:736cdf5103d1...
image registry.lab.test/portal/portal-export:1.4.0
manifest sha256:8c48a5b274e6... (792 bytes)
pushed tag 1.4.0 -> sha256:8c48a5b274e6... (was sha256:736cdf5103d1...)
1.4.0                      -> sha256:8c48a5b274e6...
sha256:736cdf5103d1...     -> sha256:736cdf5103d1...
```

The same tag, `1.4.0`, first resolved to `736cdf5103d1...` and then to `8c48a5b274e6...`. Nothing about the name told you it had changed; `push.py` only mentioned it because the store remembered the old value. The digest reference still returned the first image, and `pull.py` confirmed its body hashed to exactly that digest. Record digests in deployments and release notes, use tags as labels for people, and treat any rebuild under an existing tag as a new image that needs its own review.

If port 24100 is already in use, for example by a `registry.py` left running after an interrupted run, the new registry cannot bind the port and exits; `registry.log` then ends with `OSError: [Errno 98] Address already in use`. The loop connects to whatever already holds the port, and the pulls talk to that program instead: in the course's November 13, 2026 test, with a program that does not speak HTTP on the port, the first `pull.py` stopped with a Python traceback, which ended the block. Run `ss -ltnp | grep 24100` to see which process holds the port, stop it with `kill` and its PID if it is your own leftover `registry.py`, and run the block again.

### Check your understanding

4. The root filesystem had no `app/.env`, yet `layers.py` printed the password. Explain why, and say what Joe's build should do instead.
5. After the second push the registry served `1.4.0` with a different manifest. Explain to a colleague which reference the deployment should record and what the digest guarantees.
6. Explain to a colleague why `pull.py` can refuse a body fetched by digest but not one fetched by tag.

## Common mistakes

**Calling a container a small VM.** A container shares the host kernel. A kernel or runtime bug can cross every namespace at once; plan for it.

**Assuming root in a container is root on the host, or the reverse.** It depends on whether a user namespace maps container root to an unprivileged host ID. Check the mapping instead of assuming.

**Running containers with no limits.** Without `pids.max` and `memory.max`, one runaway process can starve every neighbor on the node.

**"Deleting" a secret in a later layer.** A whiteout hides a file; the layer that holds it still ships. Keep secrets out of every layer and rotate any that leaked.

**Deploying by tag.** A tag can point to a different image tomorrow. Pin the digest.

## Try it

This exercise takes about 25 minutes. Parts 1 and 2 run in `~/m24lab/isolate` and reuse `pids.py`. Parts 3 and 4 run in `~/m24lab/images` and reuse `build.py`, `unpack.py`, `layers.py` and the `oci/portal-1.4.0` layout. If a file is missing, rerun the worked examples' blocks in order, then come back. On an Ubuntu VM that restricts unprivileged user namespaces (see Before you start), Part 1 fails: read its captured output and do the other parts.

**Part 1: Give a process its own hostname**

Purpose: switch on one more namespace, UTS, and confirm the host is untouched.

Do: run the block. It starts a shell in new user and UTS namespaces (`-u`), sets its hostname to `m24-test` and prints it, then checks the hostname outside.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/isolate
# In new user and UTS namespaces (-u: its own hostname), set the hostname to m24-test and print it
unshare -Uru sh -c 'hostname m24-test && echo "inside:  $(hostname)"'
# Outside, check that the hostname did not change
if [ "$(hostname)" != m24-test ]; then echo "outside: hostname unchanged"; fi
)
```
```text
inside:  m24-test
outside: hostname unchanged
```

Expected: `inside:  m24-test`, then `outside: hostname unchanged`, as in the captured run. Running the block again gives the same two lines; nothing is left behind.

If it differs: if `unshare` fails with `write failed /proc/self/uid_map: Operation not permitted`, your system restricts unprivileged user namespaces (see Before you start); read the captured output instead.

**Part 2: Predict a tighter pids limit**

Purpose: practice predicting what `pids.max` allows, counting the parent process.

Do: write down how many children you expect `pids.py` to start under `TasksMax=4`, then run the block.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/isolate
# Point systemctl and systemd-run --user at your user session (its runtime folder and message bus)
export XDG_RUNTIME_DIR=/run/user/$(id -u) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus
# Run pids.py in a scope limited to 4 tasks
systemd-run --user --scope --quiet --unit=m24-pids4 -p TasksMax=4 python3 pids.py
)
```
```text
fork 4 failed: [Errno 11] Resource temporarily unavailable
children started: 3
pids.current: 4
pids.events: max 1
```

Expected: compare the output with your prediction. The captured run shows `fork 4 failed`, `children started: 3`, `pids.current: 4` and `pids.events: max 1`.

If it differs: if Python reports that it can't open `pids.py`, rerun the third worked-example block first. If `systemd-run` cannot reach your user manager, check that `systemctl --user` works (see Before you start); without it, read the captured output.

**Part 3: Test an opaque whiteout**

Purpose: find out whether an opaque whiteout removes data or only hides it.

Do: run the block. It writes `cache-demo.json`, an image where layer 1 fills `app/cache/` with two FAKE tokens and layer 2 resets the folder with an opaque whiteout and a README, then builds, unpacks and searches it. Before you read the output, answer: what is in the final root filesystem, and can someone still read `token-b`?

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/images
# Write cache-demo.json: a FAKE image whose last layer resets app/cache with an opaque whiteout
cat > cache-demo.json <<'EOF'
{"_note": "FAKE teaching image with a token cache that a later layer resets.",
 "name": "registry.lab.test/portal/cache-demo", "tag": "0.1",
 "config": {"User": "10001", "Cmd": ["python3", "/app/start.py"]},
 "layers": [
  {"note": "base: minimal OS files", "files": {"etc/os-release": "NAME=\"Northstar teaching base (FAKE)\"\n"}},
  {"note": "app: warm the token cache",
   "files": {"app/start.py": "print('start (FAKE)')\n", "app/cache/token-a": "FAKE-token-aaaa\n",
             "app/cache/token-b": "FAKE-token-bbbb\n"}},
  {"note": "reset the cache directory",
   "files": {"app/cache/.wh..wh..opq": "", "app/cache/README": "rebuilt at start\n"}}]}
EOF
# Build it (output hidden)
python3 build.py cache-demo.json oci/cache-demo > /dev/null
# Unpack it into rootfs-cache
python3 unpack.py oci/cache-demo rootfs-cache
# Show what each layer holds for app/cache/token-b
python3 layers.py oci/cache-demo app/cache/token-b
)
```
```text
layer 2: opaque whiteout clears app/cache/
root filesystem:
  app/start.py      22 bytes
  app/cache/README  17 bytes
  etc/os-release    38 bytes
layer 0: etc/os-release
layer 1: app/cache/token-a, app/cache/token-b, app/start.py
layer 2: app/cache/.wh..wh..opq, app/cache/README
app/cache/token-b is still inside layer 1: FAKE-token-bbbb
```

Expected: look at three places in the output. The `opaque whiteout clears app/cache/` line shows the whiteout was applied, the root filesystem list shows only `README` in `app/cache/`, and the last line still reads `FAKE-token-bbbb` from layer 1.

If it differs: if `build.py`, `unpack.py` or `layers.py` is missing, rerun the worked examples' image blocks in order (the build block, then the unpack block). The block rewrites its own files each time, so you can run it again.

**Part 4: Write the finding for portal-export 1.4.0**

Purpose: practice the reviewer's writing: turn what the tools printed into a finding Pat can act on, and say what your evidence does not prove.

Do: run the block to collect the evidence. It prints the manifest digest recorded in `index.json`, recomputes the hash of the manifest file with `sha256sum` (`${D#sha256:}` is `D` without its `sha256:` prefix, which is the file's name), and repeats the `layers.py` line about `app/.env`.

**Linux**

```bash
# Run the block in a subshell: its settings, cd and cleanup end with it
(
# Stop at the first failing command (-e) or unset variable (-u)
set -eu
# Use the C locale (LC_ALL=C) so any messages from bash and the tools stay in English on every machine, as in the captured output
export LC_ALL=C
# Work in the lab folder
cd ~/m24lab/images
# Keep the image's manifest digest from index.json in D
D=$(python3 -c "import json; print(json.load(open('oci/portal-1.4.0/index.json'))['manifests'][0]['digest'])")
# Print it
echo "manifest digest: $D"
# Hash the manifest blob again and print the result, to compare
echo "recomputed:      sha256:$(sha256sum oci/portal-1.4.0/blobs/sha256/${D#sha256:} | cut -d' ' -f1)"
# Show only the last line of the app/.env search
python3 layers.py oci/portal-1.4.0 app/.env | tail -1
)
```
```text
manifest digest: sha256:736cdf5103d16db7df799ea4e64a4b4f718e51f9fb2cb15f6ae96e031f24e4ca
recomputed:      sha256:736cdf5103d16db7df799ea4e64a4b4f718e51f9fb2cb15f6ae96e031f24e4ca
app/.env is still inside layer 1: DB_PASSWORD=FAKE-portal-db-pass-0000
```

Then write, in a text file or on paper: (a) a finding for Pat in four labeled lines, Rule, Evidence, Risk and Fix, using only evidence the lesson's blocks printed, and (b) two or three sentences on whether anything you ran proves Joe's claim that portal-export "can't touch anything else," and what a reviewer still needs to know.

Expected: the two digest lines must show the same 64 hex digits, starting `736cdf5103d1` like the digest skopeo printed; if they do, you have verified the manifest against its digest by hand. The last line names layer 1. Your finding should cite that digest and that layer, not only the tag.

If it differs: if the two digest lines differ, the manifest file in `oci/portal-1.4.0` was changed after `build.py` wrote it (the skopeo example changed only its copy in `bad/`): rerun the build block, then this block. If `index.json` is missing, rerun the worked examples' image blocks in order.

## Summary

- A container is an ordinary process on the host kernel; namespaces limit what it can see and control groups limit what it can use.
- A user namespace maps root inside to an unprivileged ID outside; its capabilities only work on resources the namespace governs.
- Isolation is a set of switches; a review checks which namespaces and limits are actually on.
- Control groups (cgroup v2) enforce limits for real: a fork over `pids.max` fails with `EAGAIN` and a group over `memory.max` meets the OOM killer.
- Namespaces and cgroups are not a VM boundary: every container shares one kernel, so kernel and runtime bugs matter.
- An image is layers plus a config plus a manifest, all addressed by sha256 digest; a whiteout hides a file but its layer still ships.
- Tags are movable pointers; digests name one exact image and can be verified.
- A digest protects only when something recomputes it: `skopeo copy` refused a layer whose bytes no longer matched its name.

### Key terms

- **Linux namespace:** a kernel feature that gives the processes inside it their own isolated view of one global resource, such as process IDs or network interfaces.
- **User namespace:** a namespace with its own user and group IDs, mapped to other IDs outside, so root inside can be an ordinary user on the host.
- **Control group (cgroup):** a kernel mechanism that groups processes in a hierarchy and limits and accounts for the CPU, memory, process count and other resources each group uses.
- **Container image:** a packaged root filesystem plus run settings, stored as layers, a config and a manifest.
- **Image layer:** a tar archive of filesystem changes that is applied on top of the layers below it.
- **Whiteout file:** an empty file named `.wh.` plus a path's name, which hides that path from lower layers without removing it from them.
- **Image manifest:** a JSON document that lists an image's config and layers by digest, base layer first.
- **Image tag:** a human-readable name that points to a manifest and can be moved to a different one.

## Check your answers

1. **`-u`, for a UTS namespace.** Each container can then have its own hostname without changing the host's, so logs and tools inside it report the container's name, not the host's.
2. **The Python process itself.** `pids.max` counts every task in the group, including the parent, so 1 parent plus 9 children reached the limit of 10.
3. **Root inside is uid 1000 outside.** The `uid_map` line `0 1000 1` maps container root to your own user, uid 1000, and the file made inside was owned by uid 1000 on the host. Host files are checked against that outside ID, so anything your user cannot write, container root cannot write either.
4. **Layer 1 still holds the file.** The whiteout in layer 2 only hides `.env` in the finished filesystem; the layer containing it ships with the image. The build should never copy the secret into any layer: supply it at run time or with a build-time secret feature, and rotate the password that already shipped.
5. **The digest.** It names exactly one manifest, which names exactly one config and set of layers; a tag can be moved by any later push.
6. **A tag has no expected hash.** For a digest reference the client knows what the body must hash to. For a tag it only learns the digest from what the registry sends, so it can record it but not check it against anything.

**Try it answers.**

1. The run printed `inside:  m24-test` and `outside: hostname unchanged`. **The UTS namespace gave the shell its own hostname.** Root in the user namespace may change it because the UTS namespace is owned by that user namespace; the host's hostname is a different resource.
2. The run printed `fork 4 failed` and `children started: 3`. **One parent plus three children is four tasks.** `pids.events` again shows `max 1`.
3. The run printed `layer 2: opaque whiteout clears app/cache/`, and the root filesystem lists only `app/cache/README` in that folder. **The opaque whiteout hid both tokens, but `layers.py` still read `FAKE-token-bbbb` from layer 1.** Opaque or not, a whiteout never removes data from the layer below.
4. **A finding Pat can act on names the rule, the evidence, the risk and the fix.**

    For example:

    - Rule: no secret is written into any image layer, and deployments pin images by digest.
    - Evidence: in portal-export 1.4.0 (manifest digest starting `sha256:736cdf5103d1`), `layers.py` read `DB_PASSWORD` from `app/.env` in layer 1, although the finished filesystem has no `app/.env`; the deployment file names the tag `1.4.0`, which the lab registry moved to a different manifest after one rebuild.
    - Risk: anyone who can pull the image can read the database password, and a later push under the same tag changes what runs without a review.
    - Fix: rotate the password now, pass it at run time from a secret store, rebuild with `.env` in no layer, and record the new image by digest.

    On Joe's claim: nothing you ran shows how the cluster will run portal-export. The labs proved that namespaces and limits work when they are switched on, not which switches this container gets: whether it runs in a user namespace, as which user, and with which memory and pids limits are still open questions, which the next lessons cover.

## Sources and further reading

Sources checked as of November 19, 2026 (Module 24 review). The images, registry, names and secrets are made-up teaching data.

- Aleksa Sarai, oss-security mailing list, [CVE-2019-5736 announcement](https://seclists.org/oss-sec/2019/q1/119) (February 11, 2019): the overwrite of the host runc binary, the two attack conditions (a new container from an attacker-controlled image, or attaching with `docker exec` to an existing container the attacker could write to), that the default AppArmor policy and Fedora's default SELinux policy for moby-engine did not block it, and that correct use of user namespaces, where the host root is not mapped into the container's user namespace, does.
- Arch Linux security tracker, [AVG-878](https://security.archlinux.org/AVG-878) (February 11, 2019): runc through 1.0-rc6, as used in Docker before 18.09.2, is affected.
- Linux man-pages project, [namespaces(7)](https://man7.org/linux/man-pages/man7/namespaces.7.html) (man-pages 6.19, 2026-02-08): the eight namespace types and the `/proc/<pid>/ns` links.
- Linux man-pages project, [user_namespaces(7)](https://man7.org/linux/man-pages/man7/user_namespaces.7.html) (man-pages 6.19, 2026-02-08): the full capability set inside a new user namespace, none in the parent, its limited scope, and the `uid_map` format.
- Linux kernel documentation, [Control Group v2](https://docs.kernel.org/admin-guide/cgroup-v2.html): `memory.max` and the OOM killer, `pids.max` and `EAGAIN`, `pids.events`, and the `cpu.max` format.
- Docker documentation, [Isolate containers with a user namespace](https://docs.docker.com/engine/security/userns-remap/) (fetched November 8, 2026 by the course review): user namespace remapping is a feature you configure; with userns-remap the daemon itself still runs as root, and the page points to rootless mode for running it without root. The two `docker` results in the text are from a default Docker Desktop install on Windows, run November 12, 2026.
- Open Container Initiative, [Image Layer Filesystem Changeset](https://github.com/opencontainers/image-spec/blob/main/layer.md): layers as tar changesets, whiteouts and opaque whiteouts, and layer order.
- Open Container Initiative, [Image Manifest Specification](https://github.com/opencontainers/image-spec/blob/main/manifest.md) and [Image Layout Specification](https://github.com/opencontainers/image-spec/blob/main/image-layout.md): manifest fields, base layer at index 0, `blobs/sha256`, `index.json` and the ref.name annotation.
- Open Container Initiative, [Image Configuration](https://github.com/opencontainers/image-spec/blob/main/config.md): `rootfs.diff_ids`, the digests of the uncompressed layer tar archives.
- containers/skopeo, [skopeo-inspect(1)](https://github.com/containers/skopeo/blob/main/docs/skopeo-inspect.1.md) (fetched November 12, 2026): inspect returns low-level information about an image, and `--format` takes a Go template.
- Python documentation, [tarfile](https://docs.python.org/3/library/tarfile.html): the extraction `filter` argument, added in Python 3.12, and the `'data'` filter. The lab used Ubuntu 24.04's skopeo 1.13.3 on local `oci:` and `dir:` folders only.
- Open Container Initiative, [Distribution Specification](https://github.com/opencontainers/distribution-spec/blob/main/spec.md): tags as pointers to manifests, pulling by tag or digest, and verifying a manifest against its digest.
- systemd, [systemd.resource-control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html): `CPUQuota=`, `MemoryMax=`, `MemorySwapMax=` and `TasksMax=` control `cpu.max`, `memory.max`, `memory.swap.max` and `pids.max`; the default `CPUQuota` period is 100 ms.
- Ubuntu, [Ubuntu 24.04 LTS (Noble Numbat) release notes](https://discourse.ubuntu.com/t/ubuntu-24-04-lts-noble-numbat-release-notes/39890): the Ubuntu kernel, with AppArmor, restricts unprivileged user namespaces; the feature came in Ubuntu 23.10, where it was not on by default.
- Ubuntu blog, [Restricted unprivileged user namespaces are coming to Ubuntu 23.10](https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces) (October 9, 2023): the `kernel.apparmor_restrict_unprivileged_userns` setting.
- Qualys, [three bypasses of Ubuntu unprivileged user namespace restrictions](https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt) (March 27, 2025): Ubuntu 24.04 enables the restriction by default, and an unprivileged `unshare` fails with `unshare: write failed /proc/self/uid_map: Operation not permitted`.

---

[Module 24 overview](00_Module_overview.md)

Next: [Hardening containers](24-02_container-hardening.md) (Lesson 24.2)
