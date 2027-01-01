# Lesson 9.7: Encryption at rest and in transit

Module 9: Cryptography and PKI · about 95 minutes · status: reviewed · facts checked 2026-10-30

## Why this matters

A Northstar analyst leaves a laptop in a taxi. On it are incident reports, log extracts with staff names and addresses, and a copy of a partner's data. Nobody is going to break AES. The question is simpler and more urgent: when someone powers that laptop on, or pulls the drive out and plugs it into another machine, can they read the files? If the disk is encrypted, they get a blob. If it isn't, they get everything.

This is **encryption at rest**: protecting data where it's stored, so a stolen disk, a decommissioned drive, or a copied backup is useless without the key. It's the partner to **encryption in transit**, which the TLS lesson covered: protecting data while it moves. Most real data needs both, because data spends its life alternately sitting still and moving, and a gap in either exposes it.

This lesson ties the module together on real storage. It uses the key management ideas from [Managing keys and secrets](09-06_key-management.md) (Lesson 9.6) (where does the key live, how is it recovered) and the boot-integrity ideas from [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6) (the TPM that releases a key only to a trusted system). You'll see how Windows does full-disk encryption with BitLocker and how Linux does it with LUKS, and why a recovery key matters as much as the encryption itself.

## Before you start

This lesson builds on these:

- The TPM, which stores keys so they can't be copied off the device and releases them only after measured boot, and the recovery key that unlocks an encrypted disk when the TPM won't, both from [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6).
- Symmetric encryption and AES modes, from [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2).
- Encryption in transit via TLS, from [TLS](09-05_tls.md) (Lesson 9.5).
- Where keys live and the idea of a recovery or escrow key, from [Managing keys and secrets](09-06_key-management.md) (Lesson 9.6).
- A terminal: WSL2 Ubuntu 24.04 from Module 1, or the Ubuntu lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). The `cryptsetup` steps work on a plain file as an ordinary user; only unlocking a container as a device needs sudo, and this lesson shows that step without running it. `cryptsetup` comes from the `cryptsetup-bin` package. Run `command -v cryptsetup`: if it prints a path, you're ready; if it prints nothing, install the package with the command below. The outputs shown here were captured in WSL2 Ubuntu 24.04 (cryptsetup 2.7.0) in November 2026.

This command changes the system; run it only in WSL2 or the lab guest:

**Linux**
```
# Install cryptsetup
sudo apt install cryptsetup-bin
```

If you can't install software, read the commands and use the captured outputs in this lesson instead; the Try it says what to record from them.

**If you have not read one of these, this is enough to start:**

- [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2): Encryption turns readable data (plaintext) into unreadable data (ciphertext). Symmetric encryption, such as AES, uses one key to encrypt and decrypt. Public-key encryption encrypts with a public key, and only the matching private key decrypts.

## What you'll be able to do

- Explain the difference between encryption at rest and in transit and why most data needs both, and what confidential computing adds for data in use.
- Explain what full-disk encryption protects against and what it doesn't.
- Read BitLocker's status on a Windows volume and explain the roles of the TPM and the recovery key.
- Create a LUKS-encrypted container on Linux, add a second key, and confirm the wrong passphrase is refused.
- Explain cryptographic agility and why stored encryption has to be able to change algorithms.

## At rest, in transit and agility

### The problem

Northstar's Q4 report is written on a laptop, synced to a file server, backed up to another site, and emailed to a partner. At each step it's either sitting on a disk or crossing a network. Protect only the network and a stolen backup tape leaks it. Protect only the disk and a sniffed transfer leaks it. The data needs protection in both states, and the protections are different mechanisms.

### Two states, two mechanisms

**Encryption at rest** protects stored data: files on a disk, rows in a database, objects in cloud storage, backups on tape. The threat is someone who gets the storage itself: a stolen laptop, a pulled drive, a copied backup, a discarded disk. The usual form is **full-disk encryption (FDE)**, which encrypts an entire volume so that everything on it (the operating system, the files, the swap space) is ciphertext until the disk is unlocked at boot.

**Encryption in transit** protects data moving over a network, almost always with TLS ([TLS](09-05_tls.md) (Lesson 9.5)). The threat is someone on the path: the same network, a compromised router, a malicious access point.

They defend different moments, and a classic mistake is to assume one covers the other. An HTTPS upload (in transit) to a server that stores the file in plaintext (not at rest) is exposed the moment someone steals the server's disk. A fully encrypted laptop (at rest) that uploads over plain HTTP (not in transit) leaks on the wire. Map where your data rests and where it moves, and cover every leg.

One more limit worth stating plainly: full-disk encryption protects data at rest, meaning when the system is off or the disk is removed. It does nothing once the system is running and unlocked. A laptop that's powered on and logged in has already decrypted the disk; malware or a logged-in thief reads files normally. FDE is protection against physical loss, not against a live compromise.

### The third state: data in use

Rest and transit leave a gap. To do anything with the Q4 report, a program has to decrypt it into memory: the spreadsheet that calculates the totals, the database that answers a query, the analytics job running on a cloud server. While it's being processed, data is in its third state, data in use, and there it's plaintext in RAM. Anyone who controls the machine underneath can read it: malware with enough privilege, a memory dump, or, on someone else's hardware, a cloud provider's administrator or a compromised hypervisor. Disk encryption and TLS do nothing here, and the Confidential Computing Consortium, an open community under the Linux Foundation, describes data in use as exactly the gap "that storage and network encryption leave exposed."

**Confidential computing** is the hardware answer. NIST defines it as hardware-enabled features that isolate and process encrypted data in memory, so the data is at less risk from other workloads and from the underlying system and platform. The protected area is a **trusted execution environment (TEE)**, in NIST's words "an area or enclave protected by a system processor." Intel's Trust Domain Extensions (TDX) is one example: it runs a whole virtual machine as a hardware-isolated "trust domain," encrypts its memory, and, in Intel's description, keeps data in memory "opaque to cloud service providers (CSP) or operators" and to other applications on the same machine.

Isolation alone isn't enough, because the owner of the workload can't see inside the provider's server to check that a TEE is really there. That's the job of remote attestation, the same idea you met for boot measurements in [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6): the hardware produces evidence of what is running, and the owner checks it before sending secrets in. Intel describes TDX attestation as confirming "that hardware and software configurations and policies are as expected." Only after that check does it make sense to hand the workload the key that decrypts the data.

So the full map of a data path now has three questions at every stop: is it protected at rest, in transit, and in use? For most of Northstar's systems the honest answer to the third is "no, we trust the machine," and that's often acceptable for hardware you own. It becomes a real decision when sensitive data is processed on hardware someone else runs. [Database access and data loss prevention](../25_Data_email_and_endpoint_security/25-02_database-and-dlp.md) (Lesson 25.2) returns to data in use from the other side, data loss prevention, where tools watch what people and programs do with data once it's readable.

### Cryptographic agility

The algorithms in this module are strong today. MD5 and SHA-1 were strong once too ([Encoding, hashing and encryption](09-01_hashing.md) (Lesson 9.1)). **Cryptographic agility** is a system's ability to change the algorithms it uses without rebuilding everything, so that when an algorithm weakens, you can migrate off it. Stored data makes this hard in a specific way: data encrypted years ago is still sitting there under the old algorithm, so migrating means re-encrypting it, and the system has to support reading the old while writing the new.

This is why protocols negotiate algorithms (TLS cipher suites) and why disk-encryption headers record which algorithm a volume uses rather than hard-coding one.

The next migration is already under way. In August 2024 NIST published its first post-quantum standards: FIPS 203 (ML-KEM, for key exchange), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), the last two for signatures. NIST's transition plan, NIST IR 8547 (final since October 2026), deprecates quantum-vulnerable public-key algorithms (RSA and elliptic-curve signatures and key exchange) after 2030 and disallows them after 2035. The urgent risk is to public-key cryptography, RSA and elliptic-curve key exchange and signatures: that's the "harvest now, decrypt later" threat from the TLS lesson, where a recorded key exchange could be broken later.

Symmetric encryption is in much better shape: IR 8547 says NIST doesn't expect to transition away from AES, and keeps AES-128, AES-192 and AES-256 approved. So a stolen AES-encrypted disk isn't a "harvest now, decrypt later" target. For stored data the weak point is wherever public-key cryptography wraps or delivers the key, such as a backup key encrypted to an RSA public key or a file sent with hybrid encryption.

Designing for agility means you can respond to that without starting over.

### Worked example: reasoning about a data path

No command here, just the reasoning you'd apply. Trace Northstar's Q4 report and classify the protection at each stop:

- On the analyst's laptop: at rest, covered by full-disk encryption. A stolen laptop is safe.
- Synced to the file server over the network: in transit, needs TLS. Covered.
- Stored on the file server: at rest again, needs the server's disk or the share to be encrypted. If the server stores it in plaintext, this is the weak leg, exposed to anyone who images the server's disk.
- Backed up to a second site: at rest, needs the backup itself encrypted. Backups are a frequent blind spot: the live system is encrypted, the backup isn't.
- Emailed to the partner: in transit (TLS between mail servers, if configured) and then at rest in the partner's mailbox. Server-to-server mail usually upgrades to TLS only opportunistically (STARTTLS, the same upgrade-in-place idea as LDAP's StartTLS), so an attacker on the path can strip it unless the receiving domain enforces TLS with MTA-STS or DANE. [Email protocols](../05_Core_network_services/05-06_email-protocols.md) (Lesson 5.6) covers SMTP itself.

The exercise shows the pattern: data alternates between resting and moving, and the question at every stop is "which mechanism covers this leg, and is it actually on." A single plaintext leg undoes the rest.

### Check your understanding

1. A company encrypts all its web traffic with TLS but stores uploaded files unencrypted on the server. What attack does the TLS not prevent?
2. Your fully encrypted work laptop is running and logged in when it's stolen from a desk. Does full-disk encryption protect your files? Why or why not?
3. What is cryptographic agility, and why does data at rest make it harder than data in transit?

## BitLocker and keys

### The problem

The analyst's laptop runs Windows. For full-disk encryption to actually protect a lost laptop, two things have to be true: the disk must be encrypted, and the key must not simply hand itself to anyone who powers the machine on. If the key sat unprotected on the same disk, encryption would be theater. Windows solves this with BitLocker and the TPM.

### How BitLocker uses the TPM

**BitLocker** is Windows' full-disk encryption. It encrypts the whole volume with a symmetric key, using AES in XTS mode. XTS is a mode of operation built for disks: it encrypts each sector separately and mixes the sector's position into the encryption (a value called the tweak), so two sectors holding the same bytes still give different ciphertext, and the ciphertext is exactly as big as the plaintext. That's also its limit: there's no room for an authentication tag, so unlike AES-GCM from [Symmetric and asymmetric encryption](09-02_encryption.md) (Lesson 9.2), XTS hides data but doesn't detect tampering. XTS uses two AES keys of the same size, one for the data and one for the tweak, so an AES-128 XTS key is 256 bits in total and an AES-256 XTS key is 512 bits. The interesting part is where that key lives.

BitLocker seals its key to the **TPM**, the tamper-resistant chip from [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6) that stores keys so they can't be copied off the device. During measured boot, the TPM records measurements of the firmware and boot components. It will release BitLocker's key only if those measurements match the expected trusted state. So on a normal boot of the real, unmodified system, the disk unlocks with no password and the user just logs in. But pull the drive into another machine, or tamper with the boot path, and the measurements don't match, so the TPM refuses to release the key, and the disk stays encrypted. This is why the boot-integrity chain from Module 2 matters here: the TPM's decision to unseal depends on measured boot. By default BitLocker ties the key to PCR 7 (a PCR is a TPM register that holds boot measurements; PCR 7 records the Secure Boot state) and to PCR 11, which the Windows boot manager changes before handing over to any boot loader, so an unauthorized loader can't get the key.

TPM-only unlock, the default, needs nothing from the user, and Microsoft's countermeasures guidance calls it more convenient but less secure than adding a second factor. A skilled attacker who keeps the laptop for a while can go after the hardware or after memory while the key is loaded, for example through DMA (direct memory access by a plugged-in device) or by reading memory that still holds the key; on some systems bypassing TPM-only means opening the case and soldering, at reasonable cost. A startup PIN (a TPM+PIN protector) keeps the key out of memory until the user types it, and the TPM limits PIN guessing. So high-risk laptops use TPM+PIN and hibernate rather than sleep, because a sleeping laptop resumes without asking for the PIN.

That raises the obvious question: what if the legitimate user's TPM state changes, after a firmware update, a hardware repair, or moving the disk on purpose? Then BitLocker falls back to the recovery key, the backup secret from [Boot and hardware trust](../02_How_computers_work/02-06_boot-trust.md) (Lesson 2.6): a 48-digit recovery password that unlocks the volume when the TPM won't. Where that recovery key is stored is one of the most important decisions in the whole system. If it's escrowed, meaning saved where it can be retrieved, a locked-out user can recover. BitLocker can escrow it to the user's Microsoft account on a personal device, to Microsoft Entra ID (Microsoft's cloud directory for work accounts) or to Active Directory (AD DS) on a managed one, or the user can print it or save it to a file. Module 10 covers identity services and Module 11 covers Active Directory. If it's lost, the data is gone for good, encryption working exactly as designed, against its owner. Managing recovery keys is the key-management problem from [Managing keys and secrets](09-06_key-management.md) (Lesson 9.6) applied to every laptop in an organization.

### Worked example: reading BitLocker status

On a Windows machine you can check a volume's encryption state. Open PowerShell with Run as administrator, because without elevation `Get-BitLockerVolume` stops with `Access denied`. In an elevated prompt, `manage-bde -status C:` reports the same facts as plain text. This is real output captured from a lab Windows 11 PC (`NSLAB-PC`):

**Windows PowerShell**

```powershell
# Show BitLocker's state for drive C: (run as administrator), keeping only the mount point, volume status, protection status and encryption method
Get-BitLockerVolume -MountPoint C: | Select-Object MountPoint, VolumeStatus, ProtectionStatus, EncryptionMethod
```

```text
MountPoint       : C:
VolumeStatus     : FullyEncrypted
ProtectionStatus : On
EncryptionMethod : XtsAes128
```

Read each field:

- `VolumeStatus: FullyEncrypted` means the whole volume is encrypted, not partway through.
- `ProtectionStatus: On` means a key protector is guarding the key, not just that data is encrypted. It doesn't say which protector: TPM-only, TPM+PIN and a password-only setup all show `On`. The `KeyProtector` property, which this command didn't select, lists them (Microsoft's documentation example shows `{RecoveryPassword, Tpm}`). A volume can be encrypted with protection suspended (`Suspend-BitLocker`, used for example during a firmware update), which shows `ProtectionStatus: Off`: the data stays encrypted, but the key is left on the disk in the clear, so anyone holding the disk can unlock it until protection resumes (by default after the next restart). This distinction matters when you audit a fleet: "encrypted" is not the same as "protected."
- `EncryptionMethod: XtsAes128` is the algorithm: AES-128 in XTS mode. The field exists because BitLocker supports more than one method (for example XtsAes256), which is cryptographic agility in practice.

A defender auditing laptops looks for exactly this: every volume FullyEncrypted, ProtectionStatus On, and a recovery key escrowed somewhere the organization can retrieve it. Any laptop missing one of those is a data-loss incident waiting to happen. Watch for one common case. Windows device encryption, which turns on automatically (and, since Windows 11 version 24H2, on more devices), starts with a clear key, the same state as suspended, and becomes protected only once a TPM protector exists and the recovery key is backed up to a Microsoft account, Entra ID or AD DS. Microsoft notes that a device using only local accounts stays unprotected even though its data is encrypted.

### Check your understanding

4. On a normal boot of an unmodified Windows laptop, BitLocker unlocks with no password. If someone moves that drive into a different computer, what happens, and why?
5. A laptop shows `VolumeStatus: FullyEncrypted` with `ProtectionStatus: Off`. Explain to its owner whether a thief who takes the disk could read it right now.
6. Why is where the BitLocker recovery key is stored one of the most important decisions in deploying it?

## Linux disk encryption with LUKS

### The problem

Northstar's servers and the analyst's Linux lab machines need the same protection: a disk or partition that's unreadable without a key, with room for more than one way to unlock it (an admin passphrase and a recovery passphrase, say) and the freedom to change those without re-encrypting the whole disk.

### What LUKS is

**LUKS (Linux Unified Key Setup)** is the standard format for disk encryption on Linux, managed with the `cryptsetup` tool. Its design solves a problem plain encryption doesn't: the disk's data is encrypted under one random **volume key** (older documents call it the master key), and that volume key is itself stored in the LUKS header, encrypted separately in key slots. Each **key slot** holds the volume key encrypted under one passphrase. More exactly, the passphrase first goes through a slow password hash (Argon2id is the LUKS2 default in Ubuntu 24.04's cryptsetup, as `cryptsetup --help` shows), the work-factor idea from [Signatures, key exchange and randomness](09-03_signatures.md) (Lesson 9.3), and the result encrypts that slot's copy of the volume key. That's why `luksFormat` and `luksAddKey` pause for a moment: they tune the hash to the machine so every guess is expensive, for you once and for an attacker every time.

That indirection is what makes LUKS practical. You can have several passphrases (LUKS2 allows up to 32 key slots), any of which unlocks the disk, because each slot decrypts the same volume key. You can add or remove a passphrase without touching the data, because only its slot changes, not the volume key. And changing a passphrase never re-encrypts the disk, because the data was encrypted under the volume key, not the passphrase. The volume key normally lasts for the life of the volume (`cryptsetup reencrypt` can replace it, but that re-encrypts all the data), which is also why securely wiping the header destroys the data: without the header's key slots, the volume key is unrecoverable. The flip side is that a damaged header loses everything too, so admins keep a copy made with `cryptsetup luksHeaderBackup` (the `--header-backup-file` option names the copy) somewhere safe. Treat that copy as sensitive: restoring it brings back every passphrase that was valid when it was made, including ones you removed later.

The picture shows that indirection in the container the next worked example builds: two passphrases, two key slots, one volume key.

![How a LUKS2 container is laid out, as in the lab's vault.img. The first 16 MiB hold the plaintext header, which starts with the LUKS magic, and the key slots. Slot 0 holds the volume key encrypted under the first passphrase, after a slow Argon2id hash; slot 1 holds the same volume key encrypted under the recovery passphrase. The data area after offset 16,777,216 is encrypted with AES-XTS under the volume key. Adding or removing a passphrase only changes a slot. Destroying the header destroys every copy of the volume key, so the data can't be decrypted.](assets/09-07-luks-key-slots.svg)

### Worked example: creating and managing a LUKS container

You can do this on a file that stands in for a disk, which needs no root. First, make a folder for the lesson and format a 64 MB file as LUKS, with the passphrase read from a file (a lab passphrase):

**Linux**

```bash
# Make the lab folder and move into it
mkdir -p ~/m09lab/data-encryption && cd ~/m09lab/data-encryption
# Make a 64 MB file of zeros, a blank stand-in for a disk
head -c 64000000 /dev/zero > vault.img
# Write the lab passphrase with no trailing newline
printf 'correct-horse-lab-passphrase' > pass1.txt
# Format the file as a LUKS2 encrypted volume (--batch-mode: no confirmation prompt, --key-file: passphrase from the file)
cryptsetup luksFormat --type luks2 --batch-mode --key-file pass1.txt vault.img
# Print the LUKS header and keep only the version, data segment (offset, length, cipher, sector size) and key slot lines (grep -P: Perl-style pattern)
cryptsetup luksDump vault.img | grep -P '^(LUKS header|Version|Data segments|Keyslots:)|^  [0-9]: (crypt|luks2)|^\t(offset|length|cipher|sector|Key|Cipher):'
```

What each piece does: `head -c 64000000 /dev/zero` copies 64,000,000 zero bytes into `vault.img`, a blank stand-in for a disk. `printf` writes the passphrase with no newline at the end, which matters because `--key-file` reads the whole file as the passphrase, newline included. `luksFormat` writes a new LUKS header: `--type luks2` picks the current format version, `--key-file` supplies the first passphrase, and `--batch-mode` suppresses the confirmation question cryptsetup normally asks before overwriting, so double-check the file name. `luksDump` prints the header. In the `grep`, `-P` turns on Perl-style patterns so `\t` can match a tab; the tab-indented lines are the details under each heading.

The `grep` keeps the lines this section reads; the full dump also lists a UUID, salts and digests that differ for every container:

```text
LUKS header information
Version:       	2
Data segments:
  0: crypt
	offset: 16777216 [bytes]
	length: (whole device)
	cipher: aes-xts-plain64
	sector: 4096 [bytes]
Keyslots:
  0: luks2
	Key:        512 bits
	Cipher:     aes-xts-plain64
```

Read it from the top. `Version: 2` means LUKS2. Under `Data segments`, segment 0 is the encrypted data: `offset` is where it starts, `length: (whole device)` means it runs to the end of the file, `cipher: aes-xts-plain64` is AES in XTS mode (the same family as BitLocker's; `plain64` means the sector's position supplies the tweak), and `sector: 4096 [bytes]` is the unit encrypted at a time (cryptsetup chooses it when formatting; the Try it shows a case where it picks 512). Under `Keyslots`, slot 0 is in use, and `Key: 512 bits` is the XTS key: two 256-bit halves, so this is AES-256, stronger than BitLocker's default XtsAes128. The offset, 16,777,216 bytes, is exactly 16 MiB (16 x 1,048,576), not 16 MB: a MiB is 2 to the power 20 bytes, an MB is 1,000,000. The first 16 MiB hold the header and key slots; the data area is the rest. Likewise, `head -c 64000000` made a 64 MB file, which is only about 61 MiB.

Now add a second passphrase, as you would for a recovery passphrase held separately. It goes in a new slot; the first still works:

**Linux**

```bash
# Write a second (recovery) passphrase
printf 'second-lab-recovery-passphrase' > pass2.txt
# Add it to a new key slot, proving you hold the first passphrase (--key-file)
cryptsetup luksAddKey --key-file pass1.txt vault.img pass2.txt
# Show which key slots are now in use
cryptsetup luksDump vault.img | grep -E "Keyslots:|luks2"
```

```text
Keyslots:
  0: luks2
  1: luks2
```

Two slots now hold the volume key, one per passphrase. Adding the second needed an existing one: in `luksAddKey`, `--key-file pass1.txt` proves you hold a current passphrase, and the file named after the container (`pass2.txt`) holds the new one. You can't add a key without already holding one. Confirm that a wrong passphrase is refused and a correct one accepted, using `--test-passphrase` so nothing is actually unlocked:

**Linux**

```bash
# Write a wrong passphrase
printf 'wrong' > bad.txt
# Test the wrong passphrase without opening the volume (--test-passphrase)
cryptsetup luksOpen --test-passphrase --key-file bad.txt vault.img
# Show the exit status
echo "exit $?"
# Test the recovery passphrase
cryptsetup luksOpen --test-passphrase --key-file pass2.txt vault.img
# Show the exit status
echo "exit $?"
```

```text
No key available with this passphrase.
exit 2
exit 0
```

The wrong passphrase gives "No key available with this passphrase" and exit 2; the recovery passphrase succeeds silently with exit 0. Finally, look at the raw file, starting with its first 16 bytes:

**Linux**

```bash
# Hex dump the first 16 bytes: the LUKS magic and version
head -c 16 vault.img | xxd
```

```text
00000000: 4c55 4b53 babe 0002 0000 0000 0000 4000  LUKS..........@.
```

`xxd` prints a hex dump: the offset, the bytes in hex, then the same bytes as ASCII. The file starts with `4c55 4b53 babe`, which is `LUKS` followed by the bytes BA BE: the file signature that tells tools this is LUKS. Next, `0002` is the format version, 2, and the last 8 bytes, read big-endian, are 0x4000 (16,384), the size in bytes of the header's first copy. Now look at the start of the data area, at the offset the dump gave:

**Linux**

```bash
# Hex dump 32 bytes (-l) starting at byte 16,777,216 (-s), where the data segment begins
xxd -s 16777216 -l 32 vault.img
```

```text
01000000: 0000 0000 0000 0000 0000 0000 0000 0000  ................
01000010: 0000 0000 0000 0000 0000 0000 0000 0000  ................
```

`-s` skips to an offset and `-l` limits how many bytes are shown. You should see zeros, not random-looking bytes. That's not a fault: `luksFormat` only writes a new header and key slots; it doesn't encrypt or wipe what's already in the data area. Data is encrypted as it's written through the unlocked device. On a disk that used to hold plaintext, the old data stays readable until it's overwritten, which is why you encrypt a new or wiped disk, or use `cryptsetup reencrypt --encrypt` to encrypt existing data in place. On a real system, `sudo cryptsetup luksOpen vault.img myvault` would create an unlocked device you could format and mount; it needs sudo, so run it only in the lab guest if you try it. Closing it with `sudo cryptsetup luksClose myvault` makes the data ciphertext again. Ubuntu's installer offers LUKS encryption of the whole system disk as an install option, which sets all of this up for you.

### Check your understanding

7. In LUKS, what is actually stored in each key slot, and why does that design let you add a passphrase without re-encrypting the disk?
8. You added a recovery passphrase to a LUKS volume. Someone later removes key slot 0 (the original passphrase). Can the volume still be opened? Why?
9. Explain to a colleague why destroying only the LUKS header is enough to make the whole encrypted disk unrecoverable.

## Common mistakes

**Encrypting in transit but not at rest, or the reverse.** TLS on the wire doesn't protect a stolen disk, and an encrypted disk doesn't protect a plain-HTTP upload. Cover both states for data that both moves and rests.

**Thinking full-disk encryption protects a running machine.** Once the disk is unlocked at boot and the user is logged in, files are readable. FDE defends against physical loss of an off or locked device, not against live malware or a logged-in thief.

**Losing or failing to escrow the recovery key.** Encryption that works perfectly will lock out its owner after a hardware change if the recovery key is gone. Escrow it somewhere the organization can retrieve it, and treat that store as the sensitive thing it is.

**Confusing "encrypted" with "protected."** A BitLocker volume with protection suspended, or a LUKS disk left unlocked, is encrypted but not protecting anything. Audit for the protection state, not just the encryption state.

**Assuming today's algorithm is forever.** Build and choose systems that record their algorithm and can change it. Data encrypted now may need re-encrypting later when an algorithm weakens.

## Try it

This takes about 30 minutes, in the same terminal as the worked example. Everything works on a file as an ordinary user, so no root and no real disk are needed. It uses its own folder, `~/m09lab/data-encryption/try`, and makes every file it needs, so it doesn't depend on the worked example's files. If `cryptsetup` is missing and you can't install it (see Before you start), do Parts 1 to 5 by reading the worked example's commands and outputs, and answer from those.

**Part 1: Make and format a container.**

Purpose: create a LUKS2 container from scratch, with two lab passphrase files ready.

Do:

**Linux**

```bash
# Make the Try-it folder and move into it
mkdir -p ~/m09lab/data-encryption/try && cd ~/m09lab/data-encryption/try
# Make a 32 MB blank file
head -c 32000000 /dev/zero > try.img
# Write the original passphrase
printf 'try-original-lab-passphrase' > original.txt
# Write the recovery passphrase
printf 'try-recovery-lab-passphrase' > recovery.txt
# Format try.img as LUKS2 with the original passphrase
cryptsetup luksFormat --type luks2 --batch-mode --key-file original.txt try.img
# Show the exit status
echo "exit $?"
```

Expected: `luksFormat` prints nothing and the last line is `exit 0`.

If it differs: `command not found` means `cryptsetup` isn't installed (see Before you start). A non-zero exit means the format failed: check you're in the `try` folder and that `try.img` exists, then run the block again.

**Part 2: Read the header.**

Purpose: read the cipher, key size, slots and data offset, and see whether the file size changes the offset.

Do:

**Linux**

```bash
# Print the header's version, data segment and key slot lines
cryptsetup luksDump try.img | grep -P '^(LUKS header|Version|Data segments|Keyslots:)|^  [0-9]: (crypt|luks2)|^\t(offset|length|cipher|sector|Key|Cipher):'
```

Record the cipher, the key size, which key slots are in use, and the data segment's `offset`. Compare the offset with the 64 MB worked example: did halving the file change it?

Expected: the same lines as the worked example's dump, except `sector: 512 [bytes]` in place of 4096. The 32,000,000-byte file leaves a data area of 15,222,784 bytes, which isn't a whole number of 4096-byte sectors, so cryptsetup falls back to 512-byte sectors.

If it differs: another distribution or an older cryptsetup may show a different `sector` value or offset. Record what you see and use your own offset in Part 5.

**Part 3: Add a recovery passphrase, then remove the original.**

Purpose: practice the key-slot operations that let you change passphrases without touching the data.

Do:

**Linux**

```bash
# Add the recovery passphrase to a new key slot
cryptsetup luksAddKey --key-file original.txt try.img recovery.txt
# Show the key slots in use
cryptsetup luksDump try.img | grep -E "Keyslots:|luks2"
# Remove key slot 0 (the original passphrase), proving you hold the recovery one
cryptsetup luksKillSlot --key-file recovery.txt try.img 0
# Show the key slots in use now
cryptsetup luksDump try.img | grep -E "Keyslots:|luks2"
```

In `luksKillSlot`, the key file proves you hold a passphrase that stays. Note which slots each dump shows.

Expected: the first dump lists slots 0 and 1, the second only slot 1.

If it differs: if `luksKillSlot` fails, check you passed `recovery.txt`, the passphrase that remains, not `original.txt`. If slot 1 never appeared, `luksAddKey` failed: rerun it and check its exit status with `echo "exit $?"`.

**Part 4: Test both passphrases.**

Purpose: confirm by experiment that a removed passphrase is refused and the remaining one works.

Do:

**Linux**

```bash
# Test the original passphrase
cryptsetup luksOpen --test-passphrase --key-file original.txt try.img
# Show the exit status
echo "exit $?"
# Test the recovery passphrase
cryptsetup luksOpen --test-passphrase --key-file recovery.txt try.img
# Show the exit status
echo "exit $?"
```

Record both exit codes. Which Check your understanding question did this just answer by experiment?

Expected: the same pattern as the worked example: `No key available with this passphrase.` and `exit 2`, then `exit 0`.

If it differs: if both give `exit 0`, slot 0 wasn't removed, so repeat Part 3. If both give `exit 2`, check that `recovery.txt` holds exactly the passphrase you added (no extra newline).

**Part 5: Look at the raw bytes.**

Purpose: see what the file really contains: a plaintext header, and a data area `luksFormat` never touched.

Do:

**Linux**

```bash
# Hex dump the header's first 16 bytes
head -c 16 try.img | xxd
# Hex dump 32 bytes at the start of the data segment
xxd -s 16777216 -l 32 try.img
```

Identify the LUKS magic bytes and the version. Write one sentence on why the header is readable and one on why the data area shows what it does.

Expected: the first line matches the worked example's; the data area matches what the worked example's `xxd -s` showed.

If it differs: if Part 2 gave a different offset, use that number after `-s`.

**Part 6: Read BitLocker status and write the note.**

Purpose: practice reading BitLocker status and comparing the two designs.

Do: using the worked example's captured `Get-BitLockerVolume` output (or, on a Windows machine you're allowed to check, the same command in an elevated PowerShell), say what `VolumeStatus`, `ProtectionStatus` and `EncryptionMethod` tell you, and which property would show whether the laptop uses TPM-only or TPM+PIN. Then write a short note: for the analyst's laptop (Windows) and a Linux server, name the encryption-at-rest mechanism, where its key is protected, and where the recovery key or passphrase should be kept.

Expected: your reading matches the "Read each field" list, and your note names BitLocker and LUKS.

If it differs: your own machine may show other values, such as `ProtectionStatus: Off` on a device-encryption laptop that hasn't backed up its recovery key; interpret them with the BitLocker section.

## Summary

- Encryption at rest protects stored data (a stolen disk or backup); encryption in transit protects moving data (TLS). Most data needs both.
- Full-disk encryption makes a whole volume ciphertext until it's unlocked at boot; it protects against physical loss, not a running, unlocked machine.
- BitLocker encrypts Windows volumes (AES-XTS) and seals its key to the TPM, which releases it only after a trusted measured boot.
- BitLocker's recovery key unlocks the volume when the TPM won't; where it's escrowed decides whether a locked-out user recovers or loses the data.
- LUKS is Linux disk encryption: data is encrypted under a volume key, which is stored in key slots, each encrypted under a passphrase.
- LUKS key slots let you add, remove or change passphrases without re-encrypting the data, and destroying the header destroys access to the data.
- "Encrypted" is not "protected": audit for protection state, and build for cryptographic agility so algorithms can change; the post-quantum move targets public-key algorithms, not the AES that encrypts the disk.
- Data in use is plaintext in memory; confidential computing runs it inside a hardware TEE, and attestation lets the owner check the TEE before sending keys in.

### Key terms

- **Encryption at rest:** Encryption of stored data, protecting it against theft of the storage itself.
- **Encryption in transit:** Encryption of data moving over a network, almost always via TLS.
- **Full-disk encryption (FDE):** Encrypting an entire volume so everything on it is ciphertext until the disk is unlocked.
- **Cryptographic agility:** A system's ability to change the cryptographic algorithms it uses without being rebuilt.
- **BitLocker:** Windows' full-disk encryption, which seals its volume key to the TPM.
- **LUKS (Linux Unified Key Setup):** The standard Linux disk-encryption format, managed with `cryptsetup`.
- **Volume key:** The single random key a LUKS volume's data is encrypted under, stored encrypted in the header's key slots; older documents call it the master key.
- **Key slot:** A place in the LUKS header holding the volume key encrypted under one passphrase; LUKS2 allows up to 32.
- **Confidential computing:** Hardware features that isolate data and code in memory while they are processed, protecting data in use from the platform underneath.
- **Trusted execution environment (TEE):** An area or enclave protected by the processor, in which confidential computing runs.

## Check your answers

1. **Theft of the stored files from the server.** TLS protects the upload in transit, but once the file is written to the server's disk in plaintext, anyone who images that disk (a stolen drive, a copied backup, a decommissioned server) reads it. The server needs encryption at rest too.
2. **No.** Full-disk encryption only protects the disk while it's locked, which means when the machine is off or the disk is removed. A running, logged-in laptop has already decrypted the disk, so the thief reads files normally. FDE guards against physical loss of an off device, not a live one.
3. **Cryptographic agility is the ability to change algorithms without rebuilding the system.** Data in transit is re-encrypted every connection, so a new negotiation uses the new algorithm immediately. Data at rest was encrypted once and still sits under the old algorithm, so migrating means re-encrypting stored data and supporting both old and new during the change.
4. **The disk stays encrypted and won't unlock.** The key is sealed to the original TPM and released only when measured boot matches the trusted state. A different computer has a different TPM and boot measurements, so the key is never released, and the thief gets ciphertext.
5. **No.** `ProtectionStatus: Off` means no protector is guarding the key: protection is suspended (or, on a new device, not yet finished) and the key sits on the disk in the clear. Although the data is encrypted, the key isn't guarded. Someone who takes the disk can unlock it. The data is only truly protected when protection is On.
6. **Because it decides whether a locked-out user can recover or loses the data forever.** After a firmware update or hardware change the TPM may refuse to release the key, and only the recovery key unlocks the volume. Escrowed to an account the organization controls, recovery is possible; lost, the data is gone, with the encryption working as designed.
7. **Each key slot holds the volume key, encrypted under one passphrase.** The data is encrypted under the volume key, not the passphrase, so adding a passphrase only adds a slot (another encrypted copy of the volume key) and never touches the data, which is why no re-encryption is needed.
8. **Yes, with the recovery passphrase.** Both slots hold the same volume key, so removing slot 0 removes only the original passphrase's copy. The recovery passphrase in slot 1 still decrypts the volume key and opens the volume.
9. **Because the volume key exists only inside the header's key slots.** The data is encrypted under that volume key and nothing else. Destroy the header and the volume key is unrecoverable, so the data, though physically present, can never be decrypted.

**Try it answers.**

- Part 1: `luksFormat` succeeds quietly and the last line is `exit 0`. The container is formatted with `original.txt` in key slot 0.
- Part 2: cipher `aes-xts-plain64`, a 512-bit key (AES-256 in XTS), key slot 0 in use, `sector: 512 [bytes]` (the data area isn't a multiple of 4096 bytes), and a data offset of 16777216 bytes (16 MiB), the same as the 64 MB example. The header and key-slot area have a fixed default size, so a smaller file just leaves a smaller data area (32,000,000 minus 16,777,216, about 15 MB here).
- Part 3: after `luksAddKey`, slots 0 and 1 both appear; after `luksKillSlot`, only slot 1 is left. Killing a slot needed a passphrase that stays.
- Part 4: the original passphrase is now refused exactly like a wrong one ("No key available with this passphrase", exit 2); the recovery passphrase gives exit 0. That's question 8, answered by experiment.
- Part 5: the file begins with the ASCII `LUKS` magic, then BA BE, version `0002` and the header size 0x4000. The header is readable because it's metadata cryptsetup needs to find the key slots before anything is unlocked. The data area shows the zeros `head` wrote, because `luksFormat` doesn't encrypt existing contents; only data written through the unlocked device is encrypted.
- Part 6: `FullyEncrypted` means the whole volume is encrypted; `On` means a key protector guards the key; `XtsAes128` is AES-128 in XTS mode. The `KeyProtector` property shows whether the protector is TPM-only or TPM with a PIN. A sound note says: for the Windows laptop, BitLocker, with the key sealed to the TPM (TPM+PIN for high-risk laptops) and the recovery key escrowed to the organization's Entra ID or AD DS; for the Linux server, LUKS, passphrase (or a key file protected by the system), with a recovery passphrase and a header backup kept in the organization's secret store.

## Sources and further reading

Sources and facts checked as of October 30, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- Microsoft Learn, [BitLocker overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/) and [Get-BitLockerVolume](https://learn.microsoft.com/en-us/powershell/module/bitlocker/get-bitlockervolume): BitLocker, the TPM, device encryption's clear-key state and its Windows 11 24H2 change, and the volume status fields, including `KeyProtector`.
- Microsoft Learn, [BitLocker recovery overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/recovery-overview): the 48-digit recovery password and escrow to a Microsoft account, Entra ID or AD DS.
- Microsoft Learn, [BitLocker countermeasures](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/countermeasures): PCR 7 and PCR 11, TPM-only versus TPM+PIN, DMA and memory attacks, and hibernate versus sleep.
- Microsoft Learn, [Suspend-BitLocker](https://learn.microsoft.com/en-us/powershell/module/bitlocker/suspend-bitlocker): suspension leaves the key available in the clear while the data stays encrypted.
- `cryptsetup` project, [FAQ](https://gitlab.com/cryptsetup/cryptsetup/-/wikis/FrequentlyAskedQuestions) and [LUKS specification](https://gitlab.com/cryptsetup/LUKS2-docs): volume key, key slots and the header.
- man7.org, [cryptsetup(8)](https://man7.org/linux/man-pages/man8/cryptsetup.8.html) and [cryptsetup-luksFormat(8)](https://man7.org/linux/man-pages/man8/cryptsetup-luksformat.8.html): return codes (2 is a bad passphrase), how `--key-file` treats newlines, `--batch-mode`, header backups, and that `luksFormat` doesn't wipe or encrypt the data area.
- man7.org, [cryptsetup-reencrypt(8)](https://man7.org/linux/man-pages/man8/cryptsetup-reencrypt.8.html): replacing the volume key, the 32-keyslot limit and "master key" as an obsolete name.
- IEEE, [Std 1619-2025: cryptographic protection of data on block-oriented storage devices](https://standards.ieee.org/ieee/1619/11552/): the XTS-AES disk-encryption mode both BitLocker and LUKS use; it supersedes IEEE 1619-2018.
- NIST, [SP 800-111: Guide to Storage Encryption Technologies for End User Devices](https://csrc.nist.gov/pubs/sp/800/111/final): encryption at rest for devices.
- NIST, [IR 8547: Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final): final October 2026; quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035, AES not expected to need a transition.
- RFC Editor, [RFC 8461: SMTP MTA Strict Transport Security (MTA-STS)](https://www.rfc-editor.org/rfc/rfc8461): why opportunistic STARTTLS between mail servers can be stripped, and how MTA-STS and DANE enforce TLS.
- NIST, [Definitions of the SI units: The binary prefixes](https://physics.nist.gov/cuu/Units/binary.html): MiB versus MB.
- NIST, [Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography): FIPS 203, 204 and 205 (August 2024), the transition plan, and why cryptographic agility matters for stored data.
- Confidential Computing Consortium, [home page](https://confidentialcomputing.io/) (read December 10, 2026): confidential computing protects data in use, the gap "that storage and network encryption leave exposed."
- NIST Computer Security Resource Center Glossary, [confidential computing](https://csrc.nist.gov/glossary/term/confidential_computing) and [trusted execution environment](https://csrc.nist.gov/glossary/term/trusted_execution_environment) (both from NIST IR 8320, read December 10, 2026).
- Intel, [Intel Trust Domain Extensions (Intel TDX)](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/overview.html) (read December 10, 2026): hardware-isolated trust domains, multi-key total memory encryption, data in memory opaque to providers and operators, and remote attestation.

---

Previous: [Managing keys and secrets](09-06_key-management.md) (Lesson 9.6)

[Module 9 overview](00_Module_overview.md)

Next: [Mission 9](99_Mission.md)
