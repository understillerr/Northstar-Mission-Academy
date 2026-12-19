# Lesson 2.6: Boot and hardware trust

Module 2: How computers work · about 75 minutes · status: published · facts checked 2026-10-29

## Why this matters

Antivirus, logging and endpoint tools (security software installed on each computer) all start *after* the operating system starts. So anything that runs before the operating system runs before every defense you have. If an attacker controls that early stage, they can hide from, or switch off, the tools meant to find them.

That isn't hypothetical. In June 2023 the U.S. National Security Agency (NSA) published mitigation guidance for BlackLotus, malware for Windows that works at the earliest software stage of startup. According to the NSA, BlackLotus used an older, vulnerable Windows boot loader to get around a protection called Secure Boot, then made its own components trusted on later boots. The flaw it relied on, tracked as CVE-2022-21894 and nicknamed "Baton Drop," had already been patched. (A CVE number is the public catalog ID given to one specific vulnerability, so everyone can refer to the same flaw.) The NSA warned that patching alone wasn't enough, because the old vulnerable boot loaders were still trusted by machines that had the patch.

This lesson explains what happens between pressing the power button and seeing the login screen, which parts of that process check each other, and how to see on your own computer whether those checks are switched on. Integrity (whether something was changed improperly, from [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1)) is the property at stake throughout.

## Before you start

This lesson needs only Module 1. One idea from Module 1 helps: integrity (see [What security protects](../01_Security_orientation/01-01_cia-and-risk.md) (Lesson 1.1)) means information or software hasn't been changed improperly. The Linux checks run in your WSL2 terminal or a Linux guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7); the outputs shown are from WSL2 Ubuntu 24.04. You'll also meet digital signatures, which this lesson uses only as a black box ("a check that proves who produced a file and that it wasn't changed"). How they work is taught in Module 9. Three more Module 9 words appear in this lesson, and plain-language versions are enough for now. A key is a secret number that software uses to sign something or to lock and unlock data. A hash is a short fingerprint calculated from a file's contents: change one byte of the file and the fingerprint changes. A certificate is a signed file that names a signer's key and carries an expiry date; firmware uses certificates to recognize which signers it trusts.

## What you'll be able to do

- Describe the stages a computer goes through from power-on to the operating system, and what UEFI and a boot loader do.
- Explain what Secure Boot verifies, using its databases, and what it does not protect against.
- Explain why revocation matters, using BlackLotus as the example, and name NIST's protect, detect and recover principles for firmware.
- Explain what a TPM is, how measured boot differs from Secure Boot, and why a recovery key matters.
- Check whether a computer boots with UEFI, Secure Boot and a TPM, and interpret the results.

## Boot, UEFI and Secure Boot

### The problem

When you press the power button, nothing is running yet: no operating system, no security tools. Something has to load the operating system, and something has to load *that*. Each stage hands control to the next, and each handoff is a chance for the wrong code to take over.

### The stages of boot

Firmware, which you met in [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7) as the low-level software that starts the computer, is stored on a chip on the motherboard and runs first when the computer powers on. It tests and initializes the hardware, then finds and starts the next stage. Older PCs used firmware called the Basic Input/Output System (BIOS). Modern PCs use the **Unified Extensible Firmware Interface (UEFI)**, a standard maintained by the UEFI Forum that defines how firmware starts the operating system and what services it offers.

The next stage is the **boot loader**, a small program the firmware starts whose only job is to load the operating system's core (the kernel). On Windows it's Windows Boot Manager; many Linux systems use a boot loader called GRUB. On Ubuntu with Secure Boot, the firmware first starts a small Microsoft-signed program called shim, and shim checks GRUB before starting it. With UEFI, boot loaders live as files on a small disk partition called the EFI system partition.

So the order is:

1. Power on: firmware runs and initializes the hardware.
2. Firmware starts the boot loader from the EFI system partition.
3. The boot loader loads the operating system kernel.
4. The kernel loads its drivers (add-on pieces of kernel code that operate hardware such as disks and network cards) and starts the rest of the system, including security tools.

### Secure Boot

**Secure Boot** is a UEFI feature in which the firmware checks the digital signature of each piece of boot code (firmware drivers, boot loaders and similar programs) before running it, and refuses code that isn't trusted.

Microsoft's documentation for PC makers describes how the firmware decides what's trusted, using databases stored in the firmware:

- **db** (signature database): signers and file hashes of trusted boot loaders, drivers and applications.
- **dbx** (revoked signatures database): code that is no longer trusted. If something appears in both db and dbx, dbx wins.
- **KEK** (Key Exchange Key; Microsoft's documentation calls it the Key Enrollment Key database): keys allowed to update db and dbx.
- **PK** (Platform Key): the PC maker's top-level key, which controls changes to the KEK and can turn Secure Boot off.

The dbx matters most for this lesson. It's how a trusted boot loader that later turns out to be dangerous gets *un*-trusted.

On Windows, Secure Boot is the first link in a chain. Microsoft describes Trusted Boot taking over next: the boot loader checks the Windows kernel's signature, and the kernel checks its boot drivers and startup files. Secure Boot and Trusted Boot both *prevent* tampered code from running.

### What Secure Boot doesn't do

Secure Boot checks that code is *signed by someone trusted*. It doesn't check that the code is safe. A signed boot loader with a bug is still signed. That gap is exactly what BlackLotus used, and it's why the dbx exists. Secure Boot also does nothing once the operating system is running; it protects the startup path only.

### Worked example: checking a Linux machine

You can see whether a Linux machine booted with UEFI and Secure Boot. Here is a real run in WSL2 Ubuntu 24.04 on a lab PC.

**Linux**

```bash
# List /sys/firmware/efi, the folder the kernel creates only when the system booted through UEFI
ls /sys/firmware/efi
```

```text
ls: cannot access '/sys/firmware/efi': No such file or directory
```

The kernel creates `/sys/firmware/efi` only when the system booted through UEFI. Its absence means the kernel didn't boot through UEFI firmware it can see: either the machine booted the older BIOS way, or the kernel runs in a virtual machine that doesn't give it UEFI firmware, as here in WSL2. It tells you nothing about how the Windows host itself booted. On a UEFI machine, the command lists folders such as `efivars`.

Next, ask for the Secure Boot state. The `mokutil` tool, which manages the extra keys that shim trusts on Linux (Machine Owner Keys, or MOKs), reads it with `mokutil --sb-state`, but only where `/sys/firmware/efi` exists, so the block checks for that folder first. WSL2's Ubuntu doesn't include mokutil. On a Linux guest or PC that booted through UEFI, install it once. This is the only command in the lesson that needs administrator rights: `sudo` runs a command as the administrator, and `apt install` downloads and installs a package (Module 3 covers both). Skip it in WSL2, where it would have nothing to read anyway:

```
sudo apt install mokutil
```

**Linux**

```bash
# If that folder exists (-d), ask mokutil for the Secure Boot state; otherwise print a message saying there is nothing to read
if [ -d /sys/firmware/efi ]; then mokutil --sb-state; else echo "no /sys/firmware/efi: no Secure Boot state to read"; fi
```

```text
no /sys/firmware/efi: no Secure Boot state to read
```

Read the command in pieces. `[ -d /sys/firmware/efi ]` is a test that passes when that path exists and is a folder. `if ... then ... else ... fi` runs the command after `then` when the test passes, and the command after `else` when it fails. `echo` prints the text in quotes. Module 3 teaches this syntax properly; here you only need to see that the line picks one of two actions.

This confirms the first result: without UEFI, there's no Secure Boot state to read. On a UEFI machine the `mokutil --sb-state` branch runs instead; its output reads `SecureBoot enabled` when Secure Boot is on and `SecureBoot disabled` when it's off.

What this tells you as a defender: this Linux environment has no Secure Boot protection of its own. That's normal for WSL2 and for many cloud and lab VMs, but it means boot-level checks aren't available inside it. For a WSL2 user, the protection that matters is the Windows host's own Secure Boot, which you check from Windows below. Write that down as a known gap, not a surprise.

The Windows checks use two tools. To open System Information, press the Windows key, type `msinfo32` and press Enter. To open an administrator PowerShell (PowerShell is the Windows command line; Module 7 covers it) on Windows 11, right-click the Start button, choose Terminal (Admin) and approve the prompt.

On Windows, the equivalent checks are the Secure Boot State line in System Information (`msinfo32`), which reads On, Off or Unsupported, and the PowerShell command `Confirm-SecureBootUEFI`, run as administrator. Microsoft documents that it returns True when Secure Boot is on, False when the PC supports it but it's off, and the message "Cmdlet not supported on this platform." when the PC doesn't support it or boots the legacy BIOS way. Microsoft also documents what you see if PowerShell isn't running as administrator: "Unable to set proper privileges. Access was denied." That message means reopen PowerShell as administrator; it says nothing about Secure Boot.

Here is the real result from a Windows 11 Pro desktop. In System Information, the two lines that matter read:

```text
BIOS Mode                UEFI
Secure Boot State        On
```

And in an administrator PowerShell:

**Windows PowerShell**

```powershell
# Ask the firmware whether Secure Boot is on (True or False); needs an administrator PowerShell
Confirm-SecureBootUEFI
```

```text
True
```

Both agree: this PC boots through UEFI firmware with Secure Boot turned on.

### Check your understanding

1. Put the four stages from power-on to a running operating system in order. Then say which stage your antivirus starts in, and what that means for malware sitting in stage 2.
2. Explain to a classmate what the firmware does with a boot loader that is listed in both the db and the dbx.
3. A manager says Secure Boot being on means the boot loaders are safe. Explain what Secure Boot does and doesn't check.

## Firmware and the chain of trust

### The problem

Each boot stage trusts the one before it to have checked the next. That arrangement is only as strong as its weakest link, and the earliest links are the hardest to see and the hardest to fix.

### The chain of trust

A **chain of trust** is a sequence in which each component verifies the next before handing it control, starting from something trusted by default. In a PC, the starting point is the firmware and the keys stored with it. Firmware checks the boot loader, the boot loader checks the kernel, the kernel checks its drivers.

If an early link is compromised, every later check can be lied to. That's why code that runs before the operating system is so valuable to an attacker. A **bootkit** is malware that infects the boot process, such as the boot loader, so that it runs before the operating system and its defenses.

### Worked example: why patching didn't stop BlackLotus

Walk through the NSA's June 2023 guidance step by step, asking at each point which link of the chain failed.

1. **The weakness:** some older Windows boot loaders had a flaw (CVE-2022-21894) that let an attacker get around Secure Boot enforcement.
2. **The fix:** Microsoft released patched boot loaders. Machines that installed the patch got the new versions.
3. **The gap:** the *old* boot loaders were still signed and were not in the dbx, so firmware on patched machines still trusted them. An attacker with enough control of a machine could put an old, vulnerable boot loader back.
4. **The result:** BlackLotus used that old boot loader to disable Secure Boot enforcement, then added its own trusted certificate so it loaded on later boots.

The lesson: patching fixes the new code, but **revocation**, marking old code as no longer trusted (here, by adding it to the dbx), is what stops the old code from being used. The NSA's recommended mitigations reflect this. They include applying the May 2023 Windows updates and updating installation and recovery media, configuring endpoint tools to flag changes to the EFI system partition, monitoring that partition for unexpected boot files, and, for expert administrators only, customizing Secure Boot's lists. The NSA cautioned that this last step has trade-offs, such as making some older recovery media unbootable.

What happened next shows how hard revocation is. Microsoft's revocation for this problem (tracked as CVE-2023-24932) doesn't list the old boot loaders one by one. It puts the 2011 certificate that signed every older Windows boot loader into the dbx, after the PC has switched to a boot loader signed with a newer 2023 certificate. Revoke too early and the PC's own recovery drive and installation media stop booting. So Microsoft has shipped the revocation inside Windows updates since July 2024, but switched off by default. As of the September 30, 2026 revision of Microsoft's guidance, an administrator still has to turn it on, and no date is set for automatic enforcement.

Notice how this connects to Module 1: the first flaw let attackers in, and a missing second control (revocation) decided whether the fix worked.

### Protect, detect, recover

You can't always prevent firmware attacks, so NIST frames firmware security around resilience. NIST Special Publication 800-193, Platform Firmware Resiliency Guidelines (May 2018), organizes it into three principles:

- **Protect:** defend the platform's firmware against unauthorized changes, for example by accepting only signed updates.
- **Detect:** notice when firmware or critical data has been changed without authorization.
- **Recover:** restore the firmware to a known good state quickly and securely after an attack or corruption.

The three line up with the BlackLotus guidance: updates and revocation protect, monitoring the EFI system partition detects, and restoring the partition to a known good state before rebooting recovers.

A practical note on time: Secure Boot depends on certificates, and certificates expire. Microsoft's original 2011 Secure Boot certificates expired between June 24 and October 19, 2026, and Microsoft issued 2023 replacements. A PC that never received the 2023 certificates still starts normally, but Microsoft says it can no longer receive new early-boot protections, such as Secure Boot database and revocation (dbx) updates. Since October 19, 2026 Microsoft no longer signs anything with the 2011 Windows certificate. The last Windows boot loader signed with it is frozen: such a PC keeps booting with it, but security fixes for the boot loader now come only in versions signed with the 2023 certificate, which that PC's firmware doesn't trust yet. Keeping firmware and Secure Boot databases updated is routine maintenance, not a one-time setting.

You can check a Windows PC for the 2023 certificate. This line, also for an administrator PowerShell, reads the Secure Boot signature database (the db) and looks for the new certificate's name in it. It only reads:

**Windows PowerShell**

```powershell
# Read the Secure Boot signature database (db) as text and test (-match) whether it names the Windows UEFI CA 2023 certificate; only reads
[System.Text.Encoding]::ASCII.GetString((Get-SecureBootUEFI db).bytes) -match 'Windows UEFI CA 2023'
```

```text
True
```

That is the result from the same Windows 11 desktop on November 12, 2026: the 2023 certificate is in its db. False means the PC has Secure Boot but has not received the new certificate yet, which is a reason to install pending Windows and firmware updates. True covers only one step: the certificate is in the db. It doesn't show that the PC has also switched to the boot loader signed with the 2023 certificate. For the full picture, Windows updates released since April 2026 add a status message under Windows Security > Device security > Secure Boot. The reading you want says that Secure Boot is on and all required certificate updates have been applied.

### Check your understanding

4. Explain to a colleague why a compromised boot loader is worse than a compromised application.
5. A team patched every PC for CVE-2022-21894 and closed the ticket. Explain, using the NSA's advice, why they weren't fully protected yet.
6. Match each to protect, detect or recover: (a) monitoring the EFI system partition for new files; (b) accepting only signed firmware updates; (c) restoring firmware from a known good copy.

## TPM, measured boot and recovery

### The problem

Secure Boot blocks untrusted code, but it can't tell anyone else what actually ran. If you manage a thousand laptops, you need evidence that each one started cleanly. You also need somewhere safe to keep secrets, such as disk encryption keys, that a thief with the hard drive can't simply read.

### The Trusted Platform Module

A **Trusted Platform Module (TPM)** is a small secure processor, built into the motherboard or the main processor, that performs cryptographic operations in hardware and resists tampering. Microsoft's TPM overview lists what it's used for:

- **Protecting keys.** The TPM can create keys and keep them so they can't be copied off the device. After too many wrong guesses at a key's password, it blocks further attempts.
- **Proving the device's identity.** The TPM has its own unique RSA key (RSA is one kind of signing key; Module 9 covers it), built into the chip, that a device can use to prove which device it is.
- **Recording measurements.** During startup, firmware and operating system components are measured (hashed) and the results are recorded in the TPM.

Those recorded measurements also make attestation possible, covered below. Microsoft notes that TPM 2.0 requires UEFI firmware: a device with legacy BIOS and TPM 2.0 won't work as expected. Windows 11's published minimum requirements include both: UEFI firmware that is Secure Boot capable, and TPM version 2.0. That is why a PC sold with Windows 11 normally has UEFI and a TPM 2.0, and can run with Secure Boot on.

### Measured boot

**Measured Boot** records a fingerprint of each startup component in the TPM as the computer boots, so the record can be checked later. Microsoft describes it as storing hashes of the firmware, boot loader, boot drivers and everything else that loads before anti-malware software.

The difference from Secure Boot is the key idea:

| | Secure Boot | Measured Boot |
| --- | --- | --- |
| What it does | Blocks unsigned or revoked boot code | Records what actually loaded |
| When it acts | Before each component runs | During boot; checked afterward |
| Result | Prevention | Evidence |

The picture puts the two side by side: the checks that block run along the top, and the measurements that record run down into the TPM. The next paragraph explains the TPM's registers and the signed quote it shows at the bottom.

![Four boot stages in a row, firmware, boot loader, kernel, then drivers and the rest, each checking the next: Secure Boot checks the boot loader against db and dbx, Trusted Boot checks the kernel, and the kernel checks its boot drivers. Each stage is also measured into the TPM's PCRs by extending them, and an attestation server checks a signed quote of those values afterward.](assets/02-06-boot-chain.svg)

**Attestation** is the process of proving a device's state to someone else. The TPM keeps the measurements in special registers called Platform Configuration Registers (PCRs); each new measurement is extended into a register. Extending means the TPM replaces the register's value with a hash of the old value joined to the new measurement. Nothing can write a chosen value straight into a boot-time register, and those registers return to their starting value only when the TPM itself is reset, as happens at a restart. So the final value depends on every measurement and on their order. In Microsoft's description, an attestation server sends the device a unique value, the TPM signs the boot log with its own key, the device sends the log, and the server decides whether the device is healthy, then grants full network access or a limited quarantine network. In the TPM's own terms, the signed object is a quote: the TPM signs selected PCR values together with the server's fresh value (a nonce), so an old quote can't be replayed, and the server checks that the log matches them. Because the TPM holds the measurements, malware hiding inside the operating system can't easily fake them.

### Recovery

Disk encryption can use the TPM to *seal* its key: the TPM releases the key only when the boot measurements match what's expected. If someone moves the disk to another computer, or the boot components change, the key isn't released.

That's a strength and a trap. A legitimate change, such as a firmware update or a motherboard repair, can also change the measurements. Then the system asks for a **recovery key**: a long backup secret, created when encryption was set up, that unlocks the disk when the TPM won't. Without it, the data may be unrecoverable. You'll set up disk encryption properly in Module 9; for now, the rule is that whoever enables TPM-based encryption must store the recovery key somewhere safe and separate from the device.

On Windows this encryption is called BitLocker, and its recovery key is a 48-digit number. You may be using it without having chosen to. Microsoft documents that Device Encryption, which is BitLocker switched on automatically, turns on the first time someone signs in to a supported PC with a Microsoft account or a work or school account, and attaches the recovery key to that account. So "whoever enables it" may have been Windows itself, and the key may sit in the account of whoever first set the PC up. Microsoft also states that its support staff can't retrieve or recreate a lost key.

### Worked example: checking for a TPM

Back in the same WSL2 terminal. Linux exposes a TPM as a device file named like `/dev/tpm0`. The `*` in the command below is a wildcard that stands for any ending, so `/dev/tpm*` means "every name in `/dev` that starts with tpm".

**Linux**

```bash
# List the TPM device files, if this kernel can see a TPM
ls /dev/tpm*
```

```text
ls: cannot access '/dev/tpm*': No such file or directory
```

No TPM device is visible inside WSL2. Virtual machines get a TPM only if the hypervisor provides a virtual one and it's turned on, and here none is, so this Linux environment can't do measured boot or TPM-sealed encryption itself. The Windows host may still have a TPM: check it from Windows below. On a machine with a TPM, you'd see `/dev/tpm0` and usually `/dev/tpmrm0`.

On Windows, run `Get-Tpm` in an administrator PowerShell. Without administrator rights it can print the property names with nothing after them and no error, which says nothing about whether the PC has a TPM. Microsoft's reference describes `TpmPresent` as whether there is a TPM on the computer. It describes `TpmReady` only as whether the TPM "complies with Windows Server 2012 standards"; in practice, read it as whether Windows can use the TPM. Both should read True on a computer that will use TPM-based features.

Here is the start of the real output from the same desktop, run as administrator (the full list is longer):

**Windows PowerShell**

```powershell
# Show whether this PC has a TPM (TpmPresent) and whether it is ready for use
Get-Tpm
```

```text
TpmPresent                : True
TpmReady                  : True
TpmEnabled                : True
TpmActivated              : True
TpmOwned                  : True
RestartPending            : True
ManufacturerId            : 1229870147
PpiVersion                : 1.3
ManufacturerIdTxt         : INTC
```

`TpmPresent` and `TpmReady` are both True, so this PC has a working TPM that Windows can use. `ManufacturerIdTxt` reads INTC, meaning the TPM's manufacturer is Intel. `RestartPending` is True. Microsoft's reference shows this property in its example output but doesn't describe it. The name suggests a TPM-related change is waiting for the next restart, and on its own it isn't a problem. When you check your own PC, read each line the same way: what does it claim, and does it match what you expected?

Now combine both worked examples into one finding, written the way Module 1 taught. The kernel version in it comes from `uname -r`, a command that prints the version of the running kernel:

> WSL2 Ubuntu 24.04 on a lab PC (kernel 6.18): no /sys/firmware/efi; Secure Boot state not available; no TPM device. Impact: no firmware-level protection against boot tampering and no TPM-backed measurements or key sealing inside this Linux environment; the Windows host's own Secure Boot and TPM are what protect the machine. Acceptable for a lab terminal; check the host separately.

### Check your understanding

7. Secure Boot blocks code. What does measured boot do instead, and why is that useful to an organization?
8. After a firmware update, a laptop with TPM-based disk encryption asks for a recovery key at startup. Why, and what should have been done when encryption was set up?

## Common mistakes

**Thinking Secure Boot means "no malware."** Secure Boot checks signatures at startup. Signed code can still have bugs, and Secure Boot does nothing after the operating system is running. It's one layer, not a guarantee.

**Treating a patch as the end of a boot-level fix.** BlackLotus showed that old, signed boot loaders stay trusted until they're revoked. For boot-level flaws, check whether the fix also needs revocation or updated recovery media.

**Confusing Secure Boot with measured boot.** One blocks, the other records. If someone asks "how do we know this laptop booted cleanly?", Secure Boot alone can't answer; measured boot with attestation can.

**Losing the recovery key.** TPM-based encryption is designed to refuse unlocking when something changes. Without the recovery key, a routine firmware update can lock you out of your own data. Store recovery keys before you need them, separate from the device.

**Assuming a virtual machine has the same protections as the host.** As the worked examples showed, a VM can boot without UEFI, Secure Boot or a TPM even when the physical computer has all three. Check the guest itself.

## Try it

This exercise takes about 40 minutes and uses only this lesson. You'll check the computer you use for this course (and your lab VM, if you have one), then use what you found to practise every outcome of the lesson. Nothing here changes a setting: every command only reads, and none needs `sudo`. Keep a notes file open and paste each command and its output into it as you go.

**Part 1: How did this Linux environment boot?**

- **Purpose:** find out whether the Linux kernel you're using booted through UEFI, and record which kernel it is for your finding.
- **Do:** in your WSL2 terminal (or Linux guest), run these two commands.

**Linux**

```bash
# Print the running kernel's version
uname -r
```

```text
6.18.58.1-microsoft-standard-WSL2
```

**Linux**

```bash
# List /sys/firmware/efi, which exists only after a UEFI boot
ls /sys/firmware/efi
```

- **Expected:** `uname -r` prints one line, the kernel version. In WSL2, `ls` prints the same "No such file or directory" error as the first worked example. In a guest or PC that booted through UEFI, it lists names that include `efivars`.
- **If it differs:** an error from `ls` isn't a failed exercise; it is the result. If your WSL2 does list the folder, it behaves differently from this lesson's run: record what you saw and carry on, because Part 2 will then have something to read.

**Part 2: Read the Secure Boot state without installing anything**

- **Purpose:** read whether Secure Boot is on straight from the firmware's own `SecureBoot` variable, so you need neither mokutil nor `sudo`.
- **Do:** run the line below. It's the same if, then, else pattern as the worked example. The long path is a file the kernel shows for the firmware variable named `SecureBoot`. `[ -r file ]` passes when the file exists and you're allowed to read it. `od -An -t u1` prints each byte of the file as an ordinary decimal number, without the offset column.

**Linux**

```bash
# If the SecureBoot firmware variable file exists and you may read it (-r), print each byte as a decimal number (od -An -t u1); otherwise print a message
if [ -r /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c ]; then od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c; else echo "no SecureBoot variable to read"; fi
```

```text
no SecureBoot variable to read
```

- **Expected:** in WSL2, the `else` message, because there is no `/sys/firmware/efi`. On a UEFI machine, five numbers. The kernel puts four bytes of attributes in front of every firmware variable, so ignore the first four. The fifth is the value, and the UEFI specification defines it: 1 means the firmware is operating in Secure Boot mode, 0 means it isn't.
- **If it differs:** five numbers ending in 0 on a machine you expected to be protected means Secure Boot is off. Record it and don't change anything yet; Part 8 asks what to check first. If `/sys/firmware/efi` exists but you still get the `else` message, record the state as "unknown from Linux" and check it another way (`mokutil --sb-state` if it's installed, or the firmware's own setup screen).

**Part 3: Look for a TPM from Linux**

- **Purpose:** find out whether this kernel can see a TPM, and which version it is.
- **Do:** run `ls /dev/tpm*` as in the worked example, then the line below. `[ -e path ]` passes when the path exists, and `cat` prints a file's contents.

**Linux**

```bash
# If the kernel shows a TPM (-e: the path exists), print its specification's major version; otherwise print a message
if [ -e /sys/class/tpm/tpm0 ]; then cat /sys/class/tpm/tpm0/tpm_version_major; else echo "no TPM visible to this kernel"; fi
```

```text
no TPM visible to this kernel
```

- **Expected:** in WSL2, the same `ls` error as the worked example, then the `else` message. On a machine or guest with a TPM 2.0, `ls` shows `/dev/tpm0` and the second command prints the single digit 2. The kernel documents this file as the major version of the TPM specification the device implements.
- **If it differs:** a 1 means an older TPM built to the 1.x specification; record it, because Windows 11 asks for version 2.0. A guest that shows no TPM on a PC that has one is normal: the hypervisor hasn't given that guest a virtual TPM. Don't conclude anything about the host from the guest.

**Part 4: Check the Windows host**

- **Purpose:** for a WSL2 user, the Windows host is what actually protects the machine. Read its boot mode, Secure Boot state, 2023 certificate and TPM.
- **Do:** open System Information and read the BIOS Mode and Secure Boot State lines. Then, in an administrator PowerShell, run `Confirm-SecureBootUEFI`, then the certificate line from the "Protect, detect, recover" section, then `Get-Tpm`. Copy each result into your notes.
- **Expected:** on a PC sold with Windows 11: BIOS Mode reads UEFI, Secure Boot State reads On, `Confirm-SecureBootUEFI` prints True, the certificate line prints True, and `Get-Tpm` shows `TpmPresent` and `TpmReady` as True.
- **If it differs:** "Unable to set proper privileges. Access was denied." means PowerShell isn't running as administrator; reopen it and repeat. "Cmdlet not supported on this platform" means the PC booted the legacy BIOS way or has no Secure Boot. Secure Boot State Off, or False from `Confirm-SecureBootUEFI`, is a finding: record it and go to Part 8 before changing anything. False from the certificate line means install pending Windows updates and the PC maker's firmware updates, then check again. `TpmPresent` False means there is no TPM or it's turned off in the firmware settings; record it. No Windows PC? Use this lesson's captured Windows outputs as your data, and say so in your notes.

**Part 5: Find your recovery key before you need it**

- **Purpose:** practise the recovery rule on your own machine. Find out whether your drive is encrypted and where its recovery key is stored, without changing anything.
- **Do:** on Windows 11, open Settings, choose Privacy & security, and look for Device encryption. If it's on, use a browser to open `https://aka.ms/myrecoverykey`, sign in with the Microsoft account that was used to set the PC up, and confirm that a key is listed for this device. Don't copy the key into your notes. Record only whether encryption is on and where the key is stored.
- **Expected:** one of three results. Device encryption is on and a key is listed in your account; Device encryption is off; or the setting isn't shown, which Microsoft says means the device doesn't support it or you're signed in with a standard (non-administrator) account.
- **If it differs:** encryption on but no key in your account is the dangerous case. Microsoft's guidance says the key may be in the account of whoever first set the PC up, or, for a work or school PC, with that organization's IT support. Find it now, before the next firmware update, not after a recovery prompt appears.

**Part 6: Map the chain of trust on a Windows PC**

- **Purpose:** turn the four stages and the four Secure Boot databases into one picture you can explain.
- **Do:** in your notes, write the four boot stages as four lines. On each line add (a) the name of the component at that stage on a Windows PC, (b) what checks it before it runs, and (c) for stage 2, which databases decide the answer and which keys control changes to those databases. Finish with one sentence saying what none of these checks tells you about the code.
- **Expected:** four lines and one sentence that match Try it answer 6 under "Check your answers" in substance.
- **If it differs:** reread "The stages of boot", "Secure Boot" and "What Secure Boot doesn't do", then correct the line that was off.

**Part 7: Revocation and resilience at Northstar Research**

- **Purpose:** apply revocation and NIST's protect, detect and recover to a case.
- **Do:** read the scenario and answer in your notes. Northstar Research installed the fixed Windows boot loader on all 40 of its laptops last year. This week an endpoint tool reports a new, unexpected file on one laptop's EFI system partition. (a) Does the patch alone stop an old, vulnerable boot loader from running on that laptop? Explain using the db and the dbx. (b) Sort these four actions into protect, detect or recover: the endpoint tool's alert; switching on the dbx revocation after updating recovery media; returning the EFI system partition to a known good state; accepting only signed firmware updates. (c) What should not happen to that laptop until the partition is back in a known good state, and why?
- **Expected:** three short answers that agree with Try it answer 7.
- **If it differs:** reread "Worked example: why patching didn't stop BlackLotus" and "Protect, detect, recover". If you answered yes to (a), find the step labeled "The gap".

**Part 8: Write the findings and decide**

- **Purpose:** turn your observations into findings someone else could act on, and separate what Secure Boot proves from what it doesn't.
- **Do:** for each machine you checked (the Linux environment and the Windows host), write a three-line finding in the style of the last worked example: what you observed, what it means, and whether it's acceptable for that machine's purpose. Then answer two questions. (a) If Secure Boot is off on your main computer, what's one risk, and what would you check before turning it on? (Hint: think about what has to boot afterward.) (b) Your laptop has Secure Boot on. Can Northstar Research's IT team use that fact alone to prove, from a server, that the laptop booted cleanly this morning? If not, which pieces from this lesson would let them?
- **Expected:** two findings that each name the machine, the observations, the impact and a judgment, plus two answers that agree with Try it answer 8.
- **If it differs:** if a finding only states a setting ("Secure Boot off"), add the impact and the judgment. If you answered yes to (b), reread the table in "Measured boot".

## Summary

- Startup runs in stages: firmware, boot loader, kernel, then drivers and security tools. Code that runs early runs before every defense.
- UEFI is the modern firmware standard; Secure Boot uses its db, dbx, KEK and PK databases to run only trusted, signed boot code.
- Secure Boot checks who signed code, not whether the code is safe; revocation through the dbx un-trusts dangerous old code.
- BlackLotus showed that patching without revocation leaves old vulnerable boot loaders usable.
- NIST SP 800-193 frames firmware security as protect, detect and recover.
- A TPM protects keys, records boot measurements and supports attestation; measured boot produces evidence, while Secure Boot prevents.
- TPM-sealed encryption needs a recovery key stored safely, separate from the device.
- Always check the actual machine, including virtual machines, which may lack UEFI, Secure Boot or a TPM.

### Key terms

- **Unified Extensible Firmware Interface (UEFI):** The modern firmware standard that defines how firmware starts the operating system.
- **Boot loader:** A small program the firmware starts that loads the operating system's kernel.
- **Secure Boot:** A UEFI feature in which firmware runs boot code only if its signature is trusted and not revoked.
- **Chain of trust:** A sequence in which each component verifies the next before handing it control.
- **Bootkit:** Malware that infects the boot process so it runs before the operating system and its defenses.
- **Revocation:** Marking code or a credential as no longer trusted, such as adding a boot loader to the dbx.
- **Trusted Platform Module (TPM):** A tamper-resistant secure processor that protects keys, records boot measurements and supports attestation.
- **Measured Boot:** Recording a fingerprint of each startup component in the TPM so the boot can be checked later.
- **Attestation:** Proving a device's recorded state to another party, such as a server deciding network access.
- **Recovery key:** A backup secret that unlocks an encrypted disk when the TPM won't release the key.

## Check your answers

1. **Firmware, boot loader, kernel, then drivers and the rest of the system.** The firmware initializes hardware and starts the boot loader, the boot loader loads the kernel, and the kernel loads drivers and starts everything else, including security tools. Antivirus starts in stage 4. Malware in the boot loader (stage 2) is already running by then, so it can hide from the antivirus or stop it from starting.
2. **No.** Microsoft's documentation says that when something is in both databases, the dbx takes precedence, so revoked code isn't run.
3. **No.** Secure Boot only checks that code is signed by a trusted signer and not revoked. A signed boot loader with a bug passes the check, which is the gap BlackLotus used.
4. **Because it runs before the operating system and its defenses.** Code at that stage can disable or deceive the security tools that load after it, while a compromised application starts after those tools are already running.
5. **The old vulnerable boot loaders were still trusted.** The patch replaced boot loaders on patched machines, but the old signed versions weren't in the dbx, so an attacker could put one back and the firmware would still run it.
6. **(a) Detect, (b) protect, (c) recover.**
7. **It records what loaded instead of blocking it.** The TPM-held measurements can be signed and checked by a server, giving the organization evidence of each device's boot state and a basis for allowing or quarantining it.
8. **The firmware update changed the boot measurements, so the TPM didn't release the disk key.** When encryption was set up, the recovery key should have been saved somewhere safe and separate from the laptop.

**Try it answers.**

1. In WSL2 you should have a kernel version line and the "No such file or directory" error. The error means this kernel didn't boot through UEFI firmware it can see. It says nothing about how the Windows host booted. A guest that booted through UEFI lists `efivars` instead.
2. In WSL2 you get the `else` message: there is no firmware variable to read. On a UEFI machine you get five numbers, and only the last one answers the question: 1 is Secure Boot on, 0 is off. The first four are the attribute bytes the kernel puts in front of every firmware variable.
3. In WSL2 you get no `/dev/tpm0` and the `else` message, so nothing inside this environment can use measured boot or TPM-sealed keys. A machine or guest with a TPM 2.0 shows `/dev/tpm0` and prints 2.
4. On a PC sold with Windows 11, BIOS Mode reads UEFI, Secure Boot State reads On, `Confirm-SecureBootUEFI` returns True, the certificate line returns True, and `TpmPresent` and `TpmReady` are True. Any other result is a finding to record, not necessarily a problem. For a WSL2 user these Windows results are the ones that matter, because the Linux side has no boot protections of its own.
5. A good note reads like this: "Device encryption on; recovery key listed in my Microsoft account; checked today." It never contains the key itself. If encryption is off, there's no recovery prompt to fear, but anyone who takes the drive can read it; Module 9 returns to that.
6. **Stage 1, firmware:** the PC's UEFI firmware, trusted by default as the start of the chain. **Stage 2, boot loader:** Windows Boot Manager on the EFI system partition, checked by the firmware (Secure Boot). It runs only if its signer or hash is in the db and nothing matching it is in the dbx; the KEK controls who may update db and dbx, and the PK controls the KEK. **Stage 3, kernel:** the Windows kernel, whose signature the boot loader checks (Trusted Boot). **Stage 4, drivers and the rest:** boot drivers and startup files, checked by the kernel. **What none of this tells you:** whether the signed code is free of bugs. The checks prove who signed it, not that it's safe.
7. **(a) No.** The patch puts a fixed boot loader on the laptop, but an old one is still signed by a signer in the db. Unless the old loader, or the certificate that signed it, is in the dbx, the firmware will still run it if an attacker puts it back. **(b)** The alert is detect; switching on the revocation is protect; returning the partition to a known good state is recover; accepting only signed firmware updates is protect. **(c)** It shouldn't be allowed to reboot. A reboot would run whatever now sits on the EFI system partition, before any defense starts.
8. A strong finding names the machine, the observations, the impact and a judgment, as in the worked example. "Secure Boot off" alone isn't a finding; "Secure Boot off on my daily laptop, so boot code isn't verified; not acceptable, plan to enable" is. **(a) Risk:** boot code isn't verified, so a bootkit wouldn't be blocked at startup. **Check first:** that every operating system and boot loader you use is signed and trusted, so the computer still starts after Secure Boot is on, and that you know where any disk encryption recovery key is, because changing firmware settings can trigger a recovery prompt. **(b) No.** Secure Boot blocks untrusted code but leaves nothing a server can check. That takes Measured Boot recording each component in the TPM's registers, and attestation: the server sends a fresh value, the TPM signs a quote over the register values, and the server compares it with the boot log.

## Sources and further reading

Sources checked as of October 29, 2026; the Microsoft pages, the Microsoft Support article and the tpm2-tools page were checked again on November 8, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it. The Linux checks were run on WSL2 Ubuntu 24.04 as the user `learner` on November 8, 2026, and the three Try it outputs on November 12, 2026.

- NSA, [BlackLotus Mitigation Guide](https://media.defense.gov/2023/Jun/22/2003245723/-1/-1/0/CSI_BlackLotus_Mitigation_Guide.PDF) (Cybersecurity Information Sheet, June 2023).
- UEFI Forum, [UEFI Specification 2.10, Secure Boot and Driver Signing](https://uefi.org/specs/UEFI/2.10/32_Secure_Boot_and_Driver_Signing.html): the Platform Key and the Key Exchange Key (KEK), accessed November 9, 2026. Version 2.11 (December 2024) is the current release.
- Microsoft, [Windows Secure Boot key creation and management guidance / Secure Boot for OEMs](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot) (db, dbx, KEK, PK; certificate expiry notice), accessed October 29, 2026.
- Microsoft Support, [Windows Secure Boot certificate expiration and CA updates](https://support.microsoft.com/en-gb/topic/windows-secure-boot-certificate-expiration-and-ca-updates-7ff40d33-95dc-4c3c-8725-a9b95457578e) (2011 certificate expiry dates, 2023 replacements, what devices without them miss; change log May 18, 2026), accessed November 8, 2026.
- Microsoft Support, [Windows Production CA 2011 expiration and bootloader updates](https://support.microsoft.com/help/5132953) (KB5132953, published October 22, 2026: no more signing with the 2011 certificate after October 19, 2026; the 2011-signed boot loader is frozen), accessed November 12, 2026.
- Microsoft Support, [How to manage the Windows Boot Manager revocations for Secure Boot changes associated with CVE-2023-24932](https://support.microsoft.com/en-us/topic/how-to-manage-the-windows-boot-manager-revocations-for-secure-boot-changes-associated-with-cve-2023-24932-41a975df-beb2-40c1-99a3-b3ff139f832d) (revocation of the 2011 certificate through the dbx; not enabled by default; no enforcement date; change log September 30, 2026), accessed November 12, 2026.
- Microsoft Support, [Secure Boot certificate update status in the Windows Security app](https://support.microsoft.com/en-us/topic/5ce39986-7dd2-4852-8c21-ef30dd04f046) (Windows Security > Device security > Secure Boot status messages, rolling out from April 2026), accessed November 12, 2026.
- Microsoft, [Secure the Windows boot process](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/secure-the-windows-10-boot-process) (Secure Boot, Trusted Boot, Measured Boot, attestation; last updated August 18, 2025), accessed November 8, 2026.
- Microsoft, [Trusted Platform Module technology overview](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/trusted-platform-module-overview) (keys, device authentication, platform integrity; TPM 2.0 needs UEFI; last updated August 18, 2026), accessed November 8, 2026.
- Microsoft, [Understand PCR banks on TPM 2.0 devices](https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/switch-pcr-banks-on-tpm-2-0-devices) (what a PCR is, the extend operation, when PCRs reset), accessed November 12, 2026.
- Microsoft Support, [Find your BitLocker recovery key](https://support.microsoft.com/en-us/windows/find-your-bitlocker-recovery-key-6b71ad27-0b89-ea08-f143-056f5ab347d6) (48-digit key, where it can be stored, Microsoft can't recreate it) and [Device Encryption in Windows](https://support.microsoft.com/en-us/windows/device-encryption-in-windows-cf7e2b6f-3e70-4882-9532-18633605b7df) (turns on automatically at first sign-in with a Microsoft, work or school account; Settings path), accessed November 12, 2026.
- Microsoft, [Windows 11 specifications and system requirements](https://www.microsoft.com/en-us/windows/windows-11-specifications) (UEFI, Secure Boot capable; TPM version 2.0), accessed November 12, 2026.
- Canonical, [Ubuntu security documentation: Secure Boot](https://documentation.ubuntu.com/security/docs/security-features/platform-protections/secure-boot/) (shim is signed by Microsoft and validates GRUB; Machine Owner Keys), accessed November 12, 2026.
- Linux kernel documentation, [efivarfs - a (U)EFI variable filesystem](https://docs.kernel.org/filesystems/efivarfs.html) (the first 4 bytes of each variable file are attributes) and [sysfs-class-tpm](https://www.kernel.org/doc/Documentation/ABI/stable/sysfs-class-tpm) (`tpm_version_major`), accessed November 12, 2026.
- UEFI Forum, [UEFI Specification 2.11, Boot Manager](https://uefi.org/specs/UEFI/2.11/03_Boot_Manager.html) (section 3.3, Globally Defined Variables: SecureBoot is 1 in Secure Boot mode, 0 otherwise), accessed November 12, 2026.
- man7.org, [od(1)](https://man7.org/linux/man-pages/man1/od.1.html) (`-A n` for no offsets, `-t u1` for unsigned decimal bytes), accessed November 12, 2026.
- tpm2-tools, [tpm2_quote(1)](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_quote.1/) (a quote signs selected PCR values; qualifying data adds a nonce against replay) and [tpm2_pcrextend(1)](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_pcrextend.1/), accessed November 8, 2026.
- Microsoft, [Confirm-SecureBootUEFI](https://learn.microsoft.com/en-us/powershell/module/secureboot/confirm-securebootuefi) and [Get-Tpm](https://learn.microsoft.com/en-us/powershell/module/trustedplatformmodule/get-tpm) cmdlet references.
- NIST, [SP 800-193, Platform Firmware Resiliency Guidelines](https://csrc.nist.gov/pubs/sp/800/193/final) (May 2018).
- Further reading: [UEFI Forum specifications](https://uefi.org/specifications), the standard behind UEFI and Secure Boot.

---

Previous: [Files and filesystems](02-05_filesystems.md) (Lesson 2.5)

[Module 2 overview](00_Module_overview.md)

Next: [Mission 2](99_Mission.md)
