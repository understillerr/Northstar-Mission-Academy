# Podman / Podman Desktop — setup and verification

**Where it runs:** Windows host (or the explicitly chosen lab guest)

**Access and cost:** Free local software; follow the official license.

[Official download/resource route](https://podman.io/downloads) · [Official instructions](https://podman-desktop.io/docs/installation/windows-install)

Publisher pages and requirements can change. Review the current instructions before installing; use the versions you actually record, not an assumed version from a screenshot.

## What to pick in the installer

No lesson needs this tool, so the course hasn't checked its installer screen by screen. If you install it anyway, follow the official instructions linked above, and don't let it change Npcap or another capture driver you already installed for Wireshark.

## Set it up

1. On Windows follow Podman Desktop installation and its WSL2 or Hyper-V prerequisites. Changes to Windows virtualization features may require a reboot.

2. Initialize/start a Podman machine using the Desktop onboarding flow. In a terminal run podman info; installing the GUI alone is not sufficient.

3. Run podman run --rm quay.io/podman/hello to verify image download and execution while internet access is allowed.

4. For web labs publish ports to 127.0.0.1 only. Run one exercise at a time to avoid port conflicts. Record image tags/digests used.

5. Stop the named exercise containers after use. Keep container storage separate from your evidence directory.

## Verify before starting

podman info succeeds and the hello container exits successfully.

## If the check does not pass

Record the exact error and version. Recheck the linked prerequisites, the host-versus-guest location, active network/ports and account/edition. Do not disable machine-wide security settings to force a lab to work. Use the mission's supplied-data/browser alternative while investigating.

## Save and stop

Record your outcome in the mission's My workspace tab and attach exported evidence there. The program handles the destination. Stop this exercise's services/tunnels or sign out of the exercise account as appropriate. Preserve evidence before VM rollback.

[Shared setup, isolation and saving guide](00_Shared_Setup.md)

## When the mission specifies a Linux guest

Reuse the Ubuntu VM from Mission 02. Install Podman inside that guest using the [official distribution instructions](https://podman.io/docs/installation). The Windows Desktop installation does not install the engine in a separate Ubuntu VM. Run `podman info` and `podman run --rm quay.io/podman/hello` in the guest before continuing. Windows WSL/Hyper-V onboarding applies only to the Windows route; Linux uses its native engine.

For kind, follow its [rootless container prerequisites](https://kind.sigs.k8s.io/docs/user/rootless/), including cgroup v2 and user-service delegation checks. In that Linux terminal select Podman with `export KIND_EXPERIMENTAL_PROVIDER=podman`. If the prerequisite checks fail, resolve them before creating the cluster; do not disable container isolation to bypass an error.
