# Lesson 17.2: Acquiring disks and memory

Module 17: Digital forensics · about 90 minutes · status: reviewed · facts checked 2026-11-14

## Why this matters

RFC 3227, the IETF's guide to evidence collection, puts it first in its list of things to avoid: "Don't shutdown until you've completed evidence collection." Much evidence may be lost, it says, and an attacker may have altered the startup or shutdown scripts to destroy evidence. That's the practical reason collection order matters. A disk collected tomorrow can't recreate the memory that disappeared today, and a system rebuilt this afternoon can't be imaged tonight.

On November 4, Northstar's IT administrator Joe Doe (`jdoe`) collected ws21's memory and disk, portal01's memory and disk, and files02's export volume, before ws21 was reimaged and the servers were rebuilt ([Eradication and recovery](../16_Incident_response/16-05_eradication.md) (Lesson 16.5)). Jordan Lee (`jlee`) now receives those acquisitions. The questions are what each collection preserved, what it missed, and what the record can establish. The examples below use made-up lab content; they don't recreate Northstar's evidence.

## Before you start

This lesson builds on these:

- Volatile and non-volatile storage, from [CPU, memory and storage](../02_How_computers_work/02-02_hardware-basics.md) (Lesson 2.2).
- Processes and virtual memory, from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3).
- Evidence provenance, chain of custody, working copies and hash verification, from [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1).
- A terminal: WSL2 Ubuntu 24.04 or the Ubuntu 24.04 lab guest from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), as an ordinary user, with GNU coreutils and e2fsprogs (`mkfs.ext4`, `e2fsck`, `dumpe2fs`) and about 200 MiB of free space. The worked examples were tested under WSL2 with e2fsprogs 1.47.0.

In short: record where evidence came from and every transfer, protect the preserved original, and verify working copies against the recorded hash. A matching hash supports integrity; it doesn't supply missing provenance.

Every image is a new regular file. Don't substitute a physical disk or device path, and don't mount the images.

## What you'll be able to do

- Choose between collecting from a running host and collecting its storage offline, and explain the tradeoff.
- Prioritize volatile evidence and state the limits of a memory capture.
- Distinguish raw and E01 disk images and explain write protection.
- Verify a disk image copy by hash, and show that a repair tool changes what it touches.
- Record acquisition decisions so an examiner can interpret someone else's evidence without guessing.

## Live and offline acquisition

### The problem

Northstar wants its portal back quickly. Reimaging ws21 or rebuilding portal01 before collection would replace material Jordan might need. Keeping a host running also lets its state keep changing. Collection needs a deliberate sequence, not just the fastest copy.

### Choose according to what must survive

**Live acquisition** collects evidence while a system runs. **Offline acquisition** collects storage while the original operating system isn't running, for example with the drive removed and attached to a forensic workstation. Live collection can keep volatile state but changes the host; offline collection gives stable access to storage but can't recover memory lost at shutdown. NIST SP 800-86 (2006, section 4.2.1) adds that, generally, bit-stream imaging tools shouldn't be used to copy an entire physical device from a live system, because its files and memory change constantly, so the copy can't be validated. It also says a bit-by-bit copy of a live system's logical areas, such as one volume, can be completed and validated. That's one reason a running laptop with full-disk encryption is sometimes imaged live at the volume level: once it's off, its disk holds only ciphertext unless someone has the key.

For this worked decision, assume ws21 was still running when Joe arrived and files02 was already off. These are teaching assumptions, not facts from the incident record.

| Host and starting state | Collection decision | What the choice preserves | Cost or limitation to record |
| --- | --- | --- | --- |
| ws21, running | Capture memory before a planned shutdown; then acquire its disk offline before reimaging. | A chance to keep session state, plus a separate disk acquisition. | Collection itself changes memory; shutdown changes some disk state. Record the transition and both time windows. |
| files02, already off | Keep it off and acquire storage offline before the rebuild. | The storage as it was at acquisition. | No memory capture exists. Don't claim to know its running state from disk alone. |

If a running host may use BitLocker or other disk encryption, check its protection status and secure the recovery key (from Entra ID, AD DS or the user's Microsoft account) or image the unlocked volume live before shutdown. After shutdown, an offline image without the key holds only ciphertext. Record which you did.

If files02 were still running, reassess before turning it off. If an urgent containment need changes the sequence, record the reason and the resulting evidence gap. Neither row is a universal instruction. If a host is a virtual machine or cloud instance, acquisition may instead mean a hypervisor snapshot (which can include memory) or a provider disk snapshot. Record who took it, through which console or API, and what it covers.

For the evidence record, Joe should supply the case and evidence identifiers, host and media identifiers, collector, authority and scope, initial power state, start and finish times with time zone, any known clock discrepancy, the method chosen and why, tool and version, settings, destination, size, errors, hash algorithm and result, and handling history. Record any isolation or shutdown and its time. Jordan marks anything absent as unknown rather than inventing it.

### Worked example: build a stable lab source before copying it

This creates a small ext4 filesystem inside a file and fills it from a directory with `mkfs.ext4 -d`. It's a made-up volume image without a partition table, not an acquisition of ws21. The first lines clear out any earlier run, so the block can be repeated. `truncate -s 64M source.img` makes an empty 64 MiB file to hold the filesystem; `-q` keeps `mkfs.ext4` quiet, and `-F` lets it build a filesystem in a regular file instead of a disk partition:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m17lab/acquisition && cd ~/m17lab/acquisition
# Clear out any earlier run so the block can be repeated
rm -rf seed source.img working.img ./*.sha256
# Make the folder whose contents go into the image
mkdir seed
# Write a two-line case note into it (printf prints each argument on its own line)
printf '%s\n' 'Synthetic Northstar training data only.' 'Collector in scenario: jdoe; examiner: jlee.' > seed/case-note.txt
# Make an empty 64 MiB file to hold the filesystem
truncate -s 64M source.img
# Build an ext4 filesystem in the file from seed/ (-q quiet, -F allow a regular file, -d fill from this folder)
mkfs.ext4 -q -F -d seed source.img
# Record the source image's SHA-256
sha256sum source.img > source.sha256
# Check it against the record
sha256sum -c source.sha256
```

```text
source.img: OK
```

The baseline digest is taken after the filesystem is created, because creation itself writes metadata and content. Your digest will differ from anyone else's, and from your own next run: `mkfs.ext4` writes a random filesystem ID and the current time into the image. That's also a forensic point: you can't recreate an image by repeating the steps that made it, so the image you have is the evidence. This lab source stays unmounted and unused, which makes a later exact-copy comparison meaningful. It doesn't model a live disk that keeps changing.

### Check your understanding

1. ws21 is running and will be reimaged. Explain to Joe why memory comes before shutdown and what limitation he must record.
2. files02 is already off. Should Joe boot it just to make its disk easier to copy? What should Jordan record about the missing memory evidence?

## Volatile evidence and memory

### The problem

Jordan wants to understand what ws21 was doing during the portal incident. Files on disk give only part of that picture. The evidence set includes ws21's and portal01's memory but no files02 memory. Those are different limits on what the investigation can say.

### Prioritize what disappears first

**Order of volatility** is prioritizing evidence collection by how quickly each source can disappear. RFC 3227 gives this typical sequence:

- Registers and cache: processor state changes almost immediately.
- Routing table, ARP cache, process table, kernel statistics and memory: running-system state changes continuously.
- Temporary filesystems: their contents may vanish at shutdown or cleanup.
- Disk: survives power loss but can still be overwritten.
- Remote logs and monitoring data: preserve them before rotation or retention expiry ([Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1)).
- Physical configuration and network topology: document what's needed to interpret the rest.
- Archival media: preserve retained historical material.

It's a typical order, not a promise that one tool collects every item. Adjust it for real retention and access, and document any deviation.

A **memory image** is a saved capture of a system's RAM for later examination. It can hold what never reaches disk: running processes, network connections, command lines, and encryption keys or decrypted data. But capture takes time and the capture tool itself runs on the system, so the image is neither complete nor a frozen instant. Examiners call this inconsistency smear: memory changes while the tool is still reading it. Two captures of the same live machine will never be identical, so don't try to prove a capture's integrity that way; hash the file once it's complete and verify copies against that.

For ws21, Jordan asks whether a suspicious process appears in the captured state, then compares the finding with the disk and other incident records. A missing artifact doesn't prove the process never ran. For files02, Jordan must not turn the absence of a memory file into a claim that the server had no suspicious processes. Joe's notes should give the capture interval, tool and version, destination and errors, plus any visible changes the collection caused. Write the capture to external or network storage, never to the suspect system's own disk, where it would overwrite free space the disk image should preserve.

![RFC 3227's typical order of volatility from top to bottom: registers and cache; routing table, ARP cache, process table and memory; temporary filesystems; disk; remote logs and monitoring data; physical configuration and topology; archival media. A memory image goes to external storage, never the suspect disk, and is hashed once complete.](assets/17-02-order-of-volatility.svg)

### Worked example: choosing a memory capture tool by purpose

Suppose ws21 runs Windows. The table lists tool families an organization might approve, not what Joe actually used; that comes from the acquisition record. No memory capture is performed in this lesson, and no tool output is shown. [Memory forensics](17-05_memory-forensics.md) (Lesson 17.5) examines a memory image.

| Tool | Platform | Purpose |
| --- | --- | --- |
| [WinPmem](https://github.com/Velocidex/WinPmem) | Windows | Loads its own kernel driver to read physical memory; produces a raw image. |
| [Magnet RAM Capture](https://www.magnetforensics.com/resources/magnet-ram-capture/) | Windows | Free tool that captures physical memory in a raw format (last updated July 2019). |
| [AVML](https://github.com/microsoft/avml) | Linux | Userland static binary; reads /dev/crash, /proc/kcore or /dev/mem; fails if kernel lockdown is on. |
| [LiME](https://github.com/jtsylve/LiME) | Linux and Linux-based devices | Loadable kernel module; must be built for the target's exact kernel. |

Choosing among them is a preparation decision ([Preparing for incidents](../16_Incident_response/16-01_ir-preparation.md) (Lesson 16.1)), not an incident-night one: the tool should be approved, tested and on protected media before it's needed, and RFC 3227's advice applies: don't trust the programs on the suspect system. Check current operating-system support before relying on any of them; Magnet's page, for example, lists versions up to Windows 10 and Server 2012 for a tool last updated in July 2019, and points to Magnet DumpIt for Windows (x86, x64 and ARM64) as a related tool.

### Check your understanding

3. Where do memory and disk fall in the typical order of volatility, and what are two kinds of evidence memory may hold that disk doesn't?
4. A colleague thinks a successful live capture needs no notes on timing or changes. Explain why Joe must document both.

## Disk images and write protection

### The problem

Jordan needs to examine the preserved disk without silently altering it. A repair utility may make a damaged filesystem easier to open while changing the very bytes being examined.

### Preserve the acquired bytes and identify the format

A **forensic image** is an evidence copy of storage made by a documented process with a recorded scope. A bit-stream image of a whole device copies every addressable sector; SP 800-86 notes that this includes free space (unallocated blocks, and any space outside a partition) and slack space (the unused bytes after the end of a file in the last block it occupies), which a logical copy of selected files misses, along with deleted files and other leftover data. [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3) examines that leftover data. Record the scope and any unreadable areas.

A **write blocker** is hardware or software that prevents a computer from writing to attached storage. A hardware write blocker sits between the drive and the forensic workstation; a software write blocker runs on the workstation and must be active before the drive is attached. Test the setup before relying on it. Read-only file permissions aren't a write blocker: the file's owner can change them back. And a write blocker protects only the examiner's path: a live host can keep writing to its own disk. A solid-state drive can also change its own contents through internal garbage collection once powered, even behind a write blocker. Image it promptly, and if a second read gives a different hash, record that rather than assuming tampering.

| Format | What the file holds | How to verify it |
| --- | --- | --- |
| Raw (`.img`, `.dd`) | The acquired bytes, with no container around them. | A whole-file SHA-256 comparison works for an exact copy. Keep case details in a separate record. |
| E01 (Expert Witness Format) | A container that can hold acquisition details and compressed data, often in several segment files (`.E01`, `.E02` and so on), with a checksum for each stored chunk and an MD5 digest, often with a SHA-1 digest too, of the acquired data. | Verify the whole segment set with a compatible tool: it decodes the data and compares a fresh digest with the one stored inside. The container files' own hash isn't the acquired data's hash. |

E01 stores only MD5 and SHA-1. If your policy requires SHA-256, have the imager compute it too and record it in the acquisition notes.

Renaming a raw file to `.E01` doesn't convert it. Hash the data as it is read from the source, or hash a static source before and after imaging, and confirm the completed image gives the same digest. That comparison shows the acquisition was accurate. Then protect the reference digest, and compare a fresh digest after every copy or transfer. A mismatch needs investigating; never replace the old digest to make verification pass. And no hash can show that the collector chose the right source or collected all of it.

### Worked example: verify a copy, then observe a repair's effect

Continue in the same folder. `dd` copies `source.img` (`if=`, the input file) to a new file, `working.img` (`of=`, the output file), 1 MiB at a time (`bs=1M`). Plain `dd` is fine for this lab copy, but real acquisitions use an imager that hashes while reading, logs errors and verifies the result, such as dc3dd for raw images or ewfacquire and FTK Imager for E01. In the command, `conv=excl` refuses to overwrite an existing file, `fsync` makes `dd` write the data out to storage before it finishes, and `status=none` turns off its speed report. `cut -d ' ' -f 1` keeps only the digest, the first space-separated field of `sha256sum`'s output, and `$?` holds the exit status of the command just before it. Then `e2fsck -f -y` forces a full check of the copy and answers yes to any repair. The two-second pause makes sure the check runs in a later second than the image's creation. This block works once: `conv=excl` makes a second run fail. To start again, rerun the first worked example's block, which deletes `working.img` and the digest files, then this one:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/acquisition
# Confirm the source still matches its recorded hash
sha256sum -c source.sha256
# Copy the source (if=) to a new file (of=), 1 MiB at a time; excl refuses to overwrite, fsync writes to storage before finishing, status=none hides the speed report
dd if=source.img of=working.img bs=1M conv=excl,fsync status=none
# Hash both
sha256sum source.img working.img
# Keep only the source's digest (cut -d ' ' -f 1: first space-separated field) in a variable
source_hash=$(sha256sum source.img | cut -d ' ' -f 1)
# Same for the copy
copy_hash=$(sha256sum working.img | cut -d ' ' -f 1)
# Print a line only if the two digests are equal
test "$source_hash" = "$copy_hash" && printf '%s\n' 'Copy matches source.'
# Record the copy's hash before the check
sha256sum working.img > working-before.sha256
# Wait two seconds, so the check runs in a later second than the image's creation
sleep 2
# Force a full filesystem check of the copy only (-f), answering yes to any repair (-y)
e2fsck -f -y working.img
# Save its exit status ($? = the last command's)
fsck_status=$?
# Print it
printf 'e2fsck exit status: %s\n' "$fsck_status"
# Hash both again
sha256sum source.img working.img
# Check the source against its record
sha256sum -c source.sha256
# Check the copy against its pre-check record
sha256sum -c working-before.sha256
```

```text
source.img: OK
566dcad327efaf4bf8b747f16a77218ad32f3e848cb6e68cefb529a368932a04  source.img
566dcad327efaf4bf8b747f16a77218ad32f3e848cb6e68cefb529a368932a04  working.img
Copy matches source.
e2fsck 1.47.0 (5-Feb-2023)
Pass 1: Checking inodes, blocks, and sizes
Pass 2: Checking directory structure
Pass 3: Checking directory connectivity
Pass 4: Checking reference counts
Pass 5: Checking group summary information
working.img: 12/16384 files (8.3% non-contiguous), 2066/16384 blocks
e2fsck exit status: 0
566dcad327efaf4bf8b747f16a77218ad32f3e848cb6e68cefb529a368932a04  source.img
34c9c65253a8c5e359f7a6b10bbf0c09d3672dc65a90a14d05507ed0ad8c1395  working.img
source.img: OK
working.img: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
```

Read it in order:

- The source still matches its saved digest, and the copy's digest is identical to the source's: an exact copy.
- `e2fsck` found nothing wrong. Its summary line counts what's in use: 12 of 16,384 inodes (inodes 1 to 10, which ext4 reserves, including inode 2 for the root folder; inode 11, the first ordinary inode, for `lost+found`; and inode 12 for `case-note.txt`) and 2,066 of 16,384 blocks of 4 KiB each. Exit status 0 means no errors; 1 would mean errors were corrected.
- And yet afterward, the working copy's digest is different, and its verification fails, while the source still verifies.

That's the lesson in one run. A check that reported no errors and made no repairs still wrote to the image. Recording that it checked the filesystem is a write. A hash change alone doesn't say what changed; Try it Part 2 shows how to find out. The rule follows: anything that can write, including tools that seem read-only, runs only on a separately identified working copy.

### Check your understanding

5. Why is comparing the SHA-256 of an E01 container with that of an exported raw image the wrong integrity test?
6. After the forced check, the source digest still matches but the working copy's differs. Does this show the preserved source was damaged? What should Jordan keep and record?

## Common mistakes

**Restoring service before preserving the evidence.** Collection comes before reimaging and rebuilding. Record any necessary departure and what it cost.

**Treating missing memory as a clean result.** files02's missing capture is a gap, not a finding that nothing suspicious ran.

**Calling a file copy a disk acquisition.** State whether a collection covers a device, a volume or selected files.

**Running tools on the preserved image.** Even a check that finds nothing can write. Keep the original image and its digest untouched and label any derivative.

**Overwriting a digest after a mismatch.** Keep both results and find out which file, operation and time explain the difference.

## Try it

This exercise takes about 35 minutes. Work in `~/m17lab/acquisition`. Every part needs `source.img`, `source.sha256`, `working.img` and `working-before.sha256` from the two worked examples. If any of them is missing, or you want a clean start, rerun the first worked example's block and then the second's, in that order.

**Part 1: Let `dd` protect an existing copy**

Purpose: see what `conv=excl` does when the destination already exists.

Do: save a digest of the checked `working.img`, try to copy the source over it, then confirm it didn't change. `printf` reports `dd`'s exit status from `$?`, which must be read on the very next line.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/acquisition
# Record the copy's current hash
sha256sum working.img > working-after-check.sha256
# Try the same copy again onto the existing working.img (conv=excl should refuse)
dd if=source.img of=working.img bs=1M conv=excl,fsync status=none
# Print dd's exit status
printf 'dd exit status: %s\n' "$?"
# Confirm working.img was not touched
sha256sum -c working-after-check.sha256
```

```text
dd: failed to open 'working.img': File exists
dd exit status: 1
working.img: OK
```

Expected: `dd` reports that it failed to open `working.img` because the file exists, the exit status isn't 0, and `working.img` still verifies against the digest you saved just before. Running the part again gives the same result.

If it differs: if `dd` printed nothing and its exit status is 0, `working.img` didn't exist, so `dd` made a fresh, unchecked copy. Rerun both worked example blocks in order, then this part.

**Part 2: Find what the check changed**

Purpose: locate the bytes behind the digest change in the second worked example.

Do: an ext4 filesystem keeps a summary record called the superblock, 1,024 bytes from its start: its size, inode and block counts, features, and when it was last written, mounted and checked. `dumpe2fs -h` opens the image read-only and prints the superblock as `Field: value` lines. `<( ... )` is bash process substitution: bash runs the command inside and hands its output to `diff` as if it were a file, so `diff` can compare two commands' output without temporary files. `2>/dev/null` throws away what each command prints to standard error, here `dumpe2fs`'s version line. In `diff`'s output, a line such as `13c13` means line 13 changed; lines starting `<` come from the first input (the source) and lines starting `>` from the second (the working copy). `diff` exits with 0 when its inputs match and 1 when they differ.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/acquisition
# Compare the superblocks of the two images (dumpe2fs -h prints them read-only; <( ) feeds each output to diff as a file)
diff <(dumpe2fs -h source.img 2>/dev/null) <(dumpe2fs -h working.img 2>/dev/null)
# Print diff's exit status (1 = differences found)
printf 'diff exit status: %s\n' "$?"
# Confirm the source is still unchanged
sha256sum -c source.sha256
```

```text
30c30
< Last write time:          Fri Nov 13 19:49:07 2026
---
> Last write time:          Fri Nov 13 19:49:10 2026
33c33
< Last checked:             Fri Nov 13 19:49:07 2026
---
> Last checked:             Fri Nov 13 19:49:10 2026
35c35
< Lifetime writes:          53 kB
---
> Lifetime writes:          61 kB
47c47
< Checksum:                 0x9171fbdb
---
> Checksum:                 0xea660378
diff exit status: 1
source.img: OK
```

Expected: a few `<` and `>` pairs with the same field name and different values, `diff exit status: 1`, and `source.img: OK`, because reading the source with `dumpe2fs` didn't change it. Your times and values differ from anyone else's.

If it differs: if `diff` prints nothing and its exit status is 0, `working.img` was never checked; rerun both worked example blocks. If you see `syntax error near unexpected token`, your shell isn't bash; type `bash` and try again. If `dumpe2fs` isn't found, use `/usr/sbin/dumpe2fs` in both places.

**Part 3: Show that a file name doesn't make an E01**

Purpose: tell raw and E01 images apart by their content, not their names.

Do: copy the source to a labeled derivative with an `.E01` name (never rename the original), compare digests, and look at two places in it with `xxd`. `-l 8` shows the first 8 bytes; `-s 1080 -l 2` shows 2 bytes at offset 1,080, which is 56 bytes into the superblock, where ext4 stores its magic number, 0xEF53. A real E01 segment file starts with an 8-byte signature: the letters `EVF` followed by the bytes `09 0d 0a ff 00`.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/acquisition
# Make a labeled copy with an .E01 name (never rename the original)
cp source.img renamed-source.E01
# Hash both: same content, same digest
sha256sum source.img renamed-source.E01
# Show the first 8 bytes (-l 8): a real E01 starts with EVF
xxd -l 8 renamed-source.E01
# Show 2 bytes at offset 1,080 (-s), where ext4 keeps its magic number 0xEF53
xxd -s 1080 -l 2 renamed-source.E01
```

```text
566dcad327efaf4bf8b747f16a77218ad32f3e848cb6e68cefb529a368932a04  source.img
566dcad327efaf4bf8b747f16a77218ad32f3e848cb6e68cefb529a368932a04  renamed-source.E01
00000000: 0000 0000 0000 0000                      ........
00000438: 53ef                                     S.
```

Expected: the two digests are identical, the first 8 bytes aren't the `EVF` signature, and the two bytes at offset 1,080 are `53ef`. Running the part again just overwrites the copy; delete it when you're done with `rm renamed-source.E01`.

If it differs: if `xxd` isn't found, use `od -A d -t x1 -N 8 renamed-source.E01` and `od -A d -t x1 -j 1080 -N 2 renamed-source.E01` instead. If the digests differ, run `sha256sum -c source.sha256`: a failure means the source changed, so rebuild from the first worked example.

**Part 4: Write the examination note and the next requests**

Purpose: practice the examiner's writing: separate observation from inference, state confidence, and ask for what's missing.

Do: print the recorded digests and verify both files against their saved digests. (Part 1 made `working-after-check.sha256`.) Then write a note of 150 words or fewer for Jordan with (a) observations: the made-up source, the copy, the check and the integrity results, each tied to the command that showed it; (b) one inference about what changed `working.img`, with your confidence and why; (c) why this isn't a repair of original incident evidence, and which facts about Northstar you haven't established; (d) two requests to Joe, one about ws21's memory capture and one about files02, worded as questions the acquisition record should answer.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/acquisition
# Show the three recorded hashes
cat source.sha256 working-before.sha256 working-after-check.sha256
# Check the source and the copy against their records
sha256sum -c source.sha256 working-before.sha256
```

```text
566dcad327efaf4bf8b747f16a77218ad32f3e848cb6e68cefb529a368932a04  source.img
566dcad327efaf4bf8b747f16a77218ad32f3e848cb6e68cefb529a368932a04  working.img
34c9c65253a8c5e359f7a6b10bbf0c09d3672dc65a90a14d05507ed0ad8c1395  working.img
source.img: OK
working.img: FAILED
sha256sum: WARNING: 1 computed checksum did NOT match
```

Expected: three digest lines, then `source.img: OK`, `working.img: FAILED` and a warning that one checksum didn't match. Your note uses only facts the outputs and worked examples show.

If it differs: if `cat` can't find `working-after-check.sha256`, run Part 1 first. If `working.img` verifies, the check never ran on it; rerun both worked example blocks.

## Summary

- Decide collection order before anyone restores, reimages or rebuilds an affected system.
- Live acquisition keeps volatile state but changes the host; offline acquisition gives stable storage but loses memory.
- Follow the order of volatility: memory before disk, short-retention logs before they roll over.
- A memory image is neither complete nor a frozen instant; record its interval, tool and side effects.
- Record each forensic image's scope and format; verify raw images by hash and E01 sets with a compatible tool.
- Use a tested write blocker on source media, and run every tool that can write only on a labeled working copy.
- Never overwrite a digest after a mismatch; investigate and record both results.

### Key terms

- **Live acquisition:** Collecting evidence from a system while it runs.
- **Offline acquisition:** Collecting storage while the original operating system isn't running.
- **Order of volatility:** Prioritizing evidence collection by how quickly each source can disappear.
- **Memory image:** A saved capture of a system's RAM for later examination.
- **Forensic image:** An evidence copy of storage made by a documented process with a recorded scope.
- **Write blocker:** Hardware or software that prevents a computer from writing to attached storage.

## Check your answers

1. **Shutdown would destroy ws21's memory.** Capture it first, then shut down and acquire the disk offline. Joe records the capture's time window, tool and version, and the changes collection caused, because the capture isn't a frozen or complete view, and records the shutdown time too.
2. **No.** Booting it would change its disk and still not recover the memory it had. Keep it off and acquire its storage offline. Jordan records that no memory acquisition exists for files02 and draws no conclusions about its running state from that absence.
3. **Memory comes before disk.** Memory can hold running processes, network connections, command lines and encryption keys or decrypted data that never reach disk. Recovering any of them isn't guaranteed.
4. **Because the capture changed the system it captured, while the system was also changing by itself.** Timing and notes let Jordan tell collection activity from incident activity and understand the capture's limits.
5. **They contain different bytes.** An E01 file wraps the evidence in container structure and may compress it, so its hash will never equal the raw image's. Verify the E01 segment set with a compatible tool, which checks the decoded data against the digest stored in the container, then compare the decoded data's hash with the raw image's.
6. **No.** The source still verifies, so it's unchanged. Jordan keeps the source, its original digest, the copy's before-and-after digests and the commands run, and labels the checked image as a modified working copy.

**Try it answers.**

1. **`conv=excl` refuses to overwrite an existing file.** `dd` reports that it failed to open `working.img` because the file exists, exits with a nonzero status (1 in the real run) and writes nothing, so `working.img` still verifies. A mistyped destination can't silently replace evidence or an earlier copy. To make a fresh copy, choose a new name and record it.
2. **The differing fields are the ones that record the check itself.** `Last write time` and `Last checked` move to the time of the check (the two-second pause guarantees a later second), and `Checksum`, the superblock's own checksum, changes whenever any other superblock field does. `Lifetime writes` usually changes too, because the check's writes are added to it, but `dumpe2fs` rounds that value, so a small addition may not show; in the real run it went from 53 kB to 61 kB. The check recorded when it ran and that it wrote, which changes the image's hash even though it repaired nothing. The source still verifies: reading it with `dumpe2fs` wrote nothing.
3. **Renaming or copying changes no byte**, so the digests match, and the content is still a raw ext4 image: the first bytes aren't the `EVF` signature, and offset 1,080 holds `53ef`, ext4's magic number 0xEF53 stored least significant byte first. A tool that expects E01 would reject this file. Describe evidence by what its content shows, never by its extension, and never rename evidence to a format it isn't.
4. A good note: "Observations: `source.img`, a 64 MiB lab ext4 image built from `seed/`, still verifies against the SHA-256 recorded at creation. `dd conv=excl` copied it to `working.img`; the digests matched. `e2fsck -f -y` ran on `working.img` only: exit 0, no errors. `working.img` now fails against its pre-check digest. Inference, high confidence: the check changed `working.img`, because it was the only command that wrote to it between the two digests, and Part 2 shows superblock fields it updates. `working.img` is a modified lab derivative, not a repair of incident evidence." **Nothing about Northstar is established:** the run says nothing about ws21's or portal01's real disks, how they were acquired, or whether those acquisitions were complete. Good requests: "For ws21's memory capture, what tool and version ran, from what media, between what start and finish times in what time zone, with what errors, and what digest was recorded when it completed?" and "For files02, what was its power state when you arrived, was a memory capture considered, and what method, scope and digest does the export volume's acquisition record show?"

## Sources and further reading

Sources and facts checked as of November 14, 2026.

- IETF, [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227) (BCP 55, February 2002): section 2.1, order of volatility; section 2.2, "Don't shutdown until you've completed evidence collection" and "Don't trust the programs on the system"; section 2, a transcript's output should not go to media that is part of the evidence.
- NIST, [SP 800-86: Guide to Integrating Forensic Techniques into Incident Response](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-86.pdf) (August 2006): section 3.1.2, volatile data often given priority; section 4.2.1, bit-stream imaging includes free and slack space, and generally shouldn't copy a whole physical device from a live system because the copy can't be validated, though a live system's logical areas can be copied and validated; section 4.2.2, hardware and software write blockers, with software ones loaded before the media is connected.
- NIST, [IR 8387: Digital Evidence Preservation](https://doi.org/10.6028/NIST.IR.8387) (September 2022): verified copies are identical to the original; protect hash records.
- libyal, [Expert Witness Compression Format (EWF)](https://github.com/libyal/libewf/blob/main/documentation/Expert%20Witness%20Compression%20Format%20%28EWF%29.asciidoc): E01 container layout, the `EVF` file signature, segment files, compression, chunk checksums, and the hash and digest sections that store MD5 and SHA-1 digests of the media data.
- Memory capture tools: [WinPmem](https://github.com/Velocidex/WinPmem), [Magnet RAM Capture](https://www.magnetforensics.com/resources/magnet-ram-capture/) (free; lists Windows XP to 10 and Server 2003 to 2012; v1.20 of July 24, 2019; the page lists Magnet DumpIt for Windows as related; checked November 8, 2026), [AVML](https://github.com/microsoft/avml), [LiME](https://github.com/jtsylve/LiME).
- e2fsprogs 1.47.0 source, [e2fsck/unix.c](https://raw.githubusercontent.com/tytso/e2fsprogs/v1.47.0/e2fsck/unix.c), [lib/ext2fs/closefs.c](https://raw.githubusercontent.com/tytso/e2fsprogs/v1.47.0/lib/ext2fs/closefs.c) and [lib/e2p/ls.c](https://raw.githubusercontent.com/tytso/e2fsprogs/v1.47.0/lib/e2p/ls.c): a completed check sets the last-check time and marks the superblock for writing; closing the filesystem updates the write time, lifetime writes and superblock checksum; how `dumpe2fs` prints those fields.
- Linux kernel documentation, [ext4 Block Groups](https://www.kernel.org/doc/html/latest/filesystems/ext4/blockgroup.html) and [ext4 Super Block](https://www.kernel.org/doc/html/latest/filesystems/ext4/super.html): the first 1,024 bytes are unused, the superblock starts at offset 1,024, and its magic number 0xEF53 sits at offset 0x38.
- GNU coreutils manual, [dd invocation](https://www.gnu.org/software/coreutils/manual/html_node/dd-invocation.html): `if=`, `of=`, `bs=`, `conv=excl`, `conv=fsync` and `status=none`.
- SWGDE, [Best Practices for Computer Forensic Acquisitions, 17-F-002-2.0](https://www.swgde.org/wp-content/uploads/2024/03/2023-06-15-SWGDE-Best-Practices-for-Computer-Forensic-Acquisitions-17-F-002-2.0.pdf) (June 2023): exporting BitLocker keys (7.4.3), memory smear (7.4.2), cloud as a logistical constraint (7.5), comparing the image hash with the source or acquisition stream (section 8), and NIST-approved hash algorithms (section 9) (accessed November 14, 2026).
- ISO/IEC, [27037:2012, Guidelines for identification, collection, acquisition and preservation of digital evidence](https://www.iso.org/standard/44381.html) (confirmed 2018) (accessed November 14, 2026).
- Microsoft, [BitLocker overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/): from Windows 11, version 24H2, device encryption has fewer hardware prerequisites (accessed November 14, 2026).
- Bell and Boddington, [Solid State Drives: The Beginning of the End for Current Practice in Digital Forensic Recovery?](https://commons.erau.edu/jdfsl/vol5/iss3/1), Journal of Digital Forensics, Security and Law 5(3), 2010: SSDs can change stored data on their own (accessed November 14, 2026).
- Kali Linux tool pages, [dc3dd](https://www.kali.org/tools/dc3dd/) (hashing while imaging) and [libewf](https://www.kali.org/tools/libewf/) (ewfacquire writes EWF images) (accessed November 14, 2026).
- Linux kernel documentation, [ext4 Special inodes](https://www.kernel.org/doc/html/latest/filesystems/ext4/special_inodes.html): reserved inodes, and inode 11 as the first non-reserved inode, usually `lost+found` (accessed November 14, 2026).
- e2fsprogs, [mke2fs manual source](https://raw.githubusercontent.com/tytso/e2fsprogs/master/misc/mke2fs.8.in) and [e2fsck manual source](https://raw.githubusercontent.com/tytso/e2fsprogs/master/e2fsck/e2fsck.8.in): `-d` directory population, `-f` forced checks, `-y`, and exit codes.

---

Previous: [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1)

[Module 17 overview](00_Module_overview.md)

Next: [Filesystem artifacts and timelines](17-03_filesystem-artifacts.md) (Lesson 17.3)
