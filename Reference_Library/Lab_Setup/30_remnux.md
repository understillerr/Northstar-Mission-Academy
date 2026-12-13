# REMnux — setup and verification

**Where it runs:** your WSL2 Ubuntu 24.04 terminal, as your ordinary user. The course runs REMnux as a container in rootless Podman, started with no network and with the files to examine mounted read-only. Install Podman first (PC & lab setup page "Podman").

**Access and cost:** Free, with no account. REMnux's own configuration and code are under the GNU GPL v3.0; each tool in it keeps its own license, which REMnux's tool listings show. The container image is about 6 GB to download and about 14 GB on disk (Podman reported 14,040,033,684 bytes on the author's PC), so keep at least 20 GB free.

**Where the course uses it:** [PE and ELF files](../../Lessons/26_Malware_analysis/26-02_pe-and-elf.md), Try it Part 5, triages the lesson's two harmless training stand-ins in a REMnux container with no network: Detect It Easy names the compilers, XORSearch finds the beacon address hidden with XOR key 0x5A, and capa lists the capabilities its rules match, two of which you then check against the disassembly and reject.

[Official download/resource route](https://hub.docker.com/r/remnux/remnux-distro) · [Official instructions](https://docs.remnux.org/install-distro/remnux-as-a-container)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

There is no installer. REMnux's documentation offers the distro as a virtual appliance, an install on Ubuntu, or a container image; the course uses the container image `remnux/remnux-distro:noble` (built on Ubuntu 24.04), which REMnux publishes on Docker Hub. Lesson 26.2 pins the build it was tested with (October 15, 2026: capa 9.3.1, Detect It Easy 3.21, XORSearch 1.11.4) by its digest; the plain `noble` tag gets the newest build. The course ran it on December 13, 2026 in WSL2 Ubuntu 24.04.5 with Podman 4.9.3. The virtual appliance (about 8 GB, for VirtualBox among others) is the other route REMnux documents; the course doesn't need it.

## Set it up

1. Check the free space: `df -h ~` should show at least 20 GB available. On the author's PC the download took about 3 minutes.

2. Run the first block of Lesson 26.2 Try it Part 5. It downloads the pinned image with `podman pull` and starts a throwaway container with `--network none` that prints the Ubuntu release and the three tool versions.

3. Start every analysis container the way the lesson does: `podman run --rm --network none -u remnux -v <folder>:/home/remnux/files:ro <image>`. `--network none` leaves the container only its own loopback, `-u remnux` runs it as REMnux's ordinary user, `:ro` mounts the files read-only and `--rm` deletes the container when it ends.

4. Copy in only the files you want to examine, and only ever self-built or benign training files in this course. Never run a sample in it, and never give it a network to "see what happens".

## Verify before starting

The first block prints `Ubuntu 24.04.5 LTS`, `capa 9.3.1`, `die 3.21` and `XORSearch V1.11.4`, and the triage block's first lines show `lo` as the container's only network device.

## If the check does not pass

`podman: command not found` means Podman is missing. `no space left on device` during the pull means the disk filled up: free space and pull again. If a tool's output differs from the lesson's, check that you pulled the pinned digest, not the plain `noble` tag. Record the exact error and version. Don't add a network or remove `:ro` to make something work.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there; the lesson's blocks print everything you need, and you can save any of them with `> file`. The program handles the destination. Each container deletes itself when its command ends (`--rm`), so nothing keeps running. The image stays for next time; `podman rmi` with the pinned name the lesson uses removes it and frees about 14 GB, and `~/m26lab/remnux` stays until you delete it.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)
