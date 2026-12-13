# kind / local Kubernetes — setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal, as your ordinary user. kind builds a whole Kubernetes cluster inside one rootless Podman container, and its API server listens only on 127.0.0.1. Install Podman first (PC & lab setup page "Podman").

**Access and cost:** Free and open source (Apache 2.0), with no account. `kind` and `kubectl` are single downloaded files. The node image is about 390 MB to download and 943 MB on disk, and a running one-node cluster uses about 1.2 GB more disk and about 530 MB of memory.

**Where the course uses it:** [Kubernetes objects and access](../../Lessons/24_Containers_and_Kubernetes/24-03_kubernetes-basics.md), Try it Part 5, builds a one-node cluster, loads the lesson's over-broad `jdoe-debug` binding and a FAKE secret, checks them with `kubectl auth can-i`, reads the secret with a token taken from a real Pod, then applies both fixes and watches the token stop working when its Pod is deleted.

[Official download/resource route](https://kind.sigs.k8s.io/) · [Official instructions](https://kind.sigs.k8s.io/docs/user/quick-start/)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer. kind's Quick Start offers release binaries; the course downloads kind v0.33.0 from `kind.sigs.k8s.io/dl` and `kubectl` v1.37.4 from `dl.k8s.io`, checks each against its published SHA-256 checksum, and installs both into `~/.local/bin`, so no sudo is needed. Keep `kubectl` within one minor version of the cluster (kind v0.33.0 runs Kubernetes v1.37.0). The course ran it on December 13, 2026 in WSL2 Ubuntu 24.04.5 with Podman 4.9.3 and systemd 255.

## Set it up

1. Check kind's rootless prerequisites: `podman info --format '{{.Host.CgroupsVersion}}'` prints `v2`, and `systemctl --version` shows systemd 252 or later, which hands the `cpu` controller to user services by default. Ubuntu 24.04 meets both.

2. Run the first block of Lesson 24.3 Try it Part 5. It downloads, checks and installs `kind` and `kubectl`, and prints `kind: OK` and `kubectl: OK`.

3. Run the second block. With `KIND_EXPERIMENTAL_PROVIDER=podman` set, `kind create cluster --config m24.yaml` makes the cluster `m24` with its API server on `127.0.0.1:24443`, and switches `kubectl` to the context `kind-m24` in `~/.kube/config`. The first run downloads the node image; on the author's PC that took 18 minutes, and later runs took 45 seconds.

4. Keep the API server on 127.0.0.1. kind's own configuration page strongly discourages exposing a kind cluster to anything other than loopback.

## Verify before starting

`kubectl config current-context` prints `kind-m24`, `kubectl get nodes` shows `m24-control-plane` as `Ready` with `v1.37.0`, and `podman ps --filter name=m24 --format '{{.Names}} {{.Ports}}'` shows `127.0.0.1:24443->6443/tcp`.

## If the check does not pass

If the cluster block prints nothing, kind's error is at the end of `~/m24lab/kind/create.log`. `node(s) already exist for a cluster with the name "m24"` means an old cluster is still there: delete it (below) and create it again. `bind: address already in use` means another program has port 24443: `ss -ltnp | grep 24443` names it. `running kind with rootless provider requires cgroup controllers` means the prerequisites in step 1 are not met: kind's rootless page shows the fix, which needs sudo. kind lists other WSL2 problems on its Known Issues page. Record the exact error and version. Don't publish the API server beyond 127.0.0.1 to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there; the lesson's blocks print everything you need, and you can save any of them with `> file`. The program handles the destination. Delete the cluster with `KIND_EXPERIMENTAL_PROVIDER=podman kind delete cluster --name m24`, which removes its node container and its context. The node image stays for next time; `podman images` lists it as `docker.io/kindest/node`, and `podman rmi` with its IMAGE ID removes it, and `rm ~/.local/bin/kind ~/.local/bin/kubectl` removes the two programs.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
