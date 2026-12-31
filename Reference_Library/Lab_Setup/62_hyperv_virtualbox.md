# Hyper-V and VirtualBox on the same Windows PC

**Where it runs:** your Windows host, in an Administrator prompt, with a restart each way.

**Read this first:** this page switches off machine-wide security features (Memory integrity and virtualization-based security). The course default is to leave them on and accept slower VirtualBox guests. Use this page only when a guest is too slow to work with or won't boot, you understand what you are turning off, and you will turn it back on.

[VirtualBox User Guide](https://www.virtualbox.org/manual/) · [Microsoft: virtualization apps and Hyper-V](https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/virtualization-apps-not-work-with-hyper-v) · [Microsoft: memory integrity](https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity)

## Why VirtualBox gets slow

Only one hypervisor can own the processor's virtualization features (Intel VT-x or AMD-V) at a time. When Windows starts its own hypervisor, VirtualBox can't use them directly and runs every guest through the Windows Hypervisor Platform instead, which VirtualBox calls the native API or NEM. Guests still run, but slower, and a guest with more than one CPU may fail to boot.

A guest's `VBox.log` (in the VM's `Logs` folder) shows which way it ran:

- Through Windows: `VT-x is not available` and a fall back to NEM. The VM window's status bar shows a green turtle.
- Directly: `HM: HMR3Init: VT-x w/ nested paging and unrestricted guest execution hw support`.

## What keeps the Windows hypervisor running

Any one of these starts it at boot:

- The Windows features Hyper-V, Virtual Machine Platform (WSL2 and Docker Desktop need it) and Windows Hypervisor Platform.
- Virtualization-based security (VBS), and the features that run on it: Memory integrity (Core isolation), Credential Guard, and the isolation of sign-in secrets and Windows Hello keys.

VirtualBox's manual says Hyper-V Platform, Virtual Machine Platform and Windows Hypervisor Platform must be off, and warns that Core isolation and Memory integrity use Hyper-V even then. Microsoft's troubleshooting page says to turn off Memory integrity and Credential Guard along with Hyper-V.

Check where you stand without changing anything, in an ordinary PowerShell window:

```powershell
# True means Windows started its hypervisor at boot
(Get-CimInstance Win32_ComputerSystem).HypervisorPresent
# VBS status: 0 off, 1 enabled but not running, 2 running
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object VirtualizationBasedSecurityStatus, SecurityServicesRunning
# Which hypervisor features are on: InstallState 1 enabled, 2 disabled
Get-CimInstance Win32_OptionalFeature |
  Where-Object Name -match 'Hyper|VirtualMachinePlatform|HypervisorPlatform' |
  Select-Object Name, InstallState
```

## What it costs

While the switch is off:

- **WSL2 and Docker Desktop** won't start, nor will anything else that runs its own Linux VM on Hyper-V.
- **Memory integrity** is off: the hypervisor no longer enforces kernel code integrity, so drivers and kernel code are less protected.
- **VBS** is off: Credential Guard and the isolation of sign-in secrets and Windows Hello keys stop. Windows may ask you to set up your PIN again.

Before you switch:

- **BitLocker:** boot-setting changes can bring up the recovery screen. Back up your recovery key somewhere other than this PC (Control Panel, BitLocker Drive Encryption, Back up your recovery key) and check its Key ID against `manage-bde -protectors -get C:` in an Administrator prompt.
- **Saved guests:** a guest saved, or snapshotted while running, in one mode won't resume in the other (`VERR_SSM_LOAD_CONFIG_MISMATCH`). Shut guests down before you switch. Snapshots of guests that were powered off are not affected.
- **The Memory integrity switch restarts the PC by itself.** Save your work first.

## Switch to VirtualBox mode

1. Save your work. Shut down every VirtualBox guest, and stop WSL2 with `wsl --shutdown`.
2. Make sure your BitLocker recovery key is saved off the PC.
3. In an Administrator Command Prompt, record the current boot entry, then stop the hypervisor from starting:

   ```
   bcdedit /enum {current}
   bcdedit /set {current} hypervisorlaunchtype off
   ```

4. Windows Security, Device security, Core isolation details: turn **Memory integrity** off and approve the prompt. Windows restarts.
5. Run the check above. If `HypervisorPresent` is still True and the VBS status is still 2, turn VBS off as well, in an Administrator PowerShell, then restart:

   ```powershell
   # 0 turns virtualization-based security off at the next boot
   Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -Name EnableVirtualizationBasedSecurity -Value 0 -Type DWord
   ```

6. Check again: `HypervisorPresent` False and VBS status 0. Start a guest and look for the `HM: HMR3Init: VT-x` line in its `VBox.log`.

## Switch back to WSL2 mode

1. Shut down every VirtualBox guest. If you gave a guest more CPUs for VirtualBox mode, set it back to what worked before.
2. In an Administrator PowerShell:

   ```powershell
   # Turn VBS back on and let the hypervisor start at boot
   Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -Name EnableVirtualizationBasedSecurity -Value 1 -Type DWord
   bcdedit /set '{current}' hypervisorlaunchtype auto
   ```

3. Turn **Memory integrity** back on in Windows Security. Windows restarts.
4. Check: `HypervisorPresent` True, VBS status 2, and `wsl -l -v` lists your distribution as version 2 and starts it.

## What this looked like on a test PC

Windows 11 Pro build 26300, Intel Core i9-9900K, VirtualBox 7.2.10, November 22, 2026. Before: only Virtual Machine Platform was on, Memory integrity was running, and every `VBox.log` showed the fall back to NEM. A Windows 11 guest with 2 CPUs hung in its firmware, so it had been kept at 1 CPU.

- `hypervisorlaunchtype off` plus Memory integrity off was not enough: after the restart the hypervisor was still present and VBS still running, with no services in it. Only setting `EnableVirtualizationBasedSecurity` to 0 and restarting again gave `HypervisorPresent` False and VBS status 0.
- After that, the Windows 11 guest booted with 2 CPUs to its lock screen in under a minute, and its `VBox.log` showed `HM: HMR3Init: VT-x w/ nested paging and unrestricted guest execution hw support`.
- A Kali guest saved earlier under Hyper-V failed to resume (`apic#0: Config mismatch ... VERR_SSM_LOAD_CONFIG_MISMATCH`). Discarding its saved state and starting it cold worked.
- Switching back took one Administrator PowerShell step and Memory integrity on. After the restart, the hypervisor and VBS were running again, with Memory integrity among the running services, and WSL2's Ubuntu started. The 2-CPU guest was set back to 1 CPU.
- No PIN reset and no BitLocker screen appeared on this PC. Yours may differ.

## If you'd rather not switch

Leave everything on, run one guest at a time, and expect boots to take minutes, not seconds. If a guest hangs at boot, such as Windows or Kali, try it with one CPU (Settings, System, Processor). Don't go below the number a guest's own page gives: Security Onion needs at least 2, and the course set 2 for OPNsense and Proxmox. Wazuh asks for 4, though the course's own lab server ran on 2. If a guest won't run that way on your PC, read that part's printed outputs in the lesson instead, or switch modes as above.

[VirtualBox setup](02_virtualbox.md)
