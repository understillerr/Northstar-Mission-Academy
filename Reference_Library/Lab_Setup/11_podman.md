# Podman: setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal, the same one the lessons use. Containers run as your ordinary user, not as root.

**Access and cost:** Free. Ubuntu ships Podman in its own package repositories, so there is nothing to download from another site and no account. Installing it is one sudo step; images you pull need disk space (Keycloak's is about 480 MB, Juice Shop's about 360 MB and WebGoat's about 580 MB).

**Where the course uses it:** [Single sign-on and federation](../../Lessons/10_Identity_and_access/10-05_sso.md), Try it Part 7, installs Podman and runs the Keycloak identity provider in a container published only on 127.0.0.1. [Broken access control](../../Lessons/21_Web_and_API_security/21-03_broken-access-control.md), Try it Part 6, runs OWASP Juice Shop with it, and [SAML and JWT signature flaws](../../Lessons/21_Web_and_API_security/21-17_saml-and-jwt-signature-flaws.md), Try it Part 4, runs OWASP WebGoat, both the same way. [Alert triage and the SOC workflow](../../Lessons/14_Logging_SIEM_and_security_operations/14-04_alert-triage.md), Try it Part 9, runs Microsoft's Kusto emulator and Splunk Free side by side to ask the same questions in KQL and SPL; their images need about 3.5 GB and 5.5 GB of disk. [Indicators and OSINT](../../Lessons/19_Threat_intelligence_and_hunting/19-02_iocs-and-osint.md), Try it Part 6, runs a MISP server's seven containers with podman-compose; it also needs Ubuntu's small name-resolution plugin for Podman's networks, which that part installs. [Kubernetes objects and access](../../Lessons/24_Containers_and_Kubernetes/24-03_kubernetes-basics.md), Try it Part 5, runs a one-node kind Kubernetes cluster in a rootless Podman container. [PE and ELF files](../../Lessons/26_Malware_analysis/26-02_pe-and-elf.md), Try it Part 5, runs the REMnux malware analysis toolkit in a container with no network; its image needs about 14 GB of disk.

[Official download/resource route](https://podman.io/) · [Official instructions](https://podman.io/docs/installation)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer screen: Podman comes from Ubuntu's packages, and the course doesn't use Podman Desktop on Windows. The course ran it with Podman 4.9.3 in WSL2 Ubuntu 24.04.5 in December 2026.

## Set it up

1. In your WSL2 Ubuntu terminal, refresh the package lists and install Podman: `sudo apt-get update && sudo apt-get -y install podman`. This is the only step that needs sudo.

2. Check it: `podman --version` should print a version line such as `podman version 4.9.3`.

3. Publish container ports to `127.0.0.1` only, for example `-p 127.0.0.1:8080:8080`, so nothing else on your network can reach a lab service. Run one exercise at a time to avoid port clashes.

4. Give each lab container a name with `--name`, and remove it when you're done with `podman stop NAME && podman rm NAME`. `podman ps -a` lists any left over.

## Verify before starting

`podman --version` prints a version, and `podman ps -a` runs without an error (an empty list is fine).

## If the check does not pass

`Unable to locate package podman` means `apt-get update` failed; check your internet connection and run it again. `address already in use` when a container starts means another program holds the port: `ss -ltnp` names it. Record the exact error and version. Don't run containers with sudo to get past an error: that makes them root containers, which the lessons don't need.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop and remove this exercise's containers. Downloaded images stay until you remove them with `podman rmi`.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)

## For kind

kind runs on this rootless Podman with no extra setup in WSL2 Ubuntu 24.04: its [rootless prerequisites](https://kind.sigs.k8s.io/docs/user/rootless/) are cgroup v2 (`podman info --format '{{.Host.CgroupsVersion}}'` prints `v2`) and systemd handing the `cpu` controller to user services, which systemd 252 and later do by default (Ubuntu 24.04 has 255). Select Podman with `export KIND_EXPERIMENTAL_PROVIDER=podman`. Lesson 24.3 Try it Part 5 has the steps; the PC & lab setup page "kind / local Kubernetes" sums them up. If a prerequisite check fails, fix it as kind's page says; do not disable container isolation to get past an error.
