# Lesson 2.2: CPU, memory and storage

Module 2: How computers work · about 65 minutes · status: published · facts checked 2026-10-29

## Why this matters

On January 3, 2018, researchers disclosed two hardware flaws called Meltdown and Spectre. They weren't bugs in any program. They were in the processors themselves, chips that were already inside most of the world's computers, phones and cloud servers. The researchers verified Spectre on Intel, AMD and ARM processors. Meltdown was demonstrated on Intel processors. The CERT Coordination Center's advisory explained that both attacks use the processor's cache as a side channel (a way to learn a secret from how a system behaves, such as how long something takes, instead of reading the secret directly) to leak data that programs were never supposed to see, including memory belonging to the operating system.

Patching them took operating system updates, processor firmware updates and changes to compilers (the tools that turn a programmer's source code into instructions a processor can run), and some fixes slowed systems down. Security teams had to explain to managers why a "hardware problem" needed software patches and why cloud servers were at the greatest risk.

You can't follow that story, or the many like it, without knowing what a processor, a register, memory and a cache are. Attackers target the places data lives. This lesson shows you where those places are, how data moves between them, and what each one means for a defender. It also teaches you to read your own machine's hardware report, including the lines where Linux tells you whether it is protected against Meltdown and Spectre.

## Before you start

- [How computers represent data](02-01_data-representation.md) (Lesson 2.1): everything inside a computer is stored as bits, grouped into bytes and usually written in hexadecimal. Multi-byte values are stored in a byte order called endianness. You'll see both ideas in real hardware output in this lesson.
- A Linux terminal: your everyday WSL2 Ubuntu terminal from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7), a Linux guest in that lab, or a browser terminal. The outputs shown here are from WSL2 Ubuntu 24.04 on a lab PC. Every number in them describes that machine, so yours will differ.

## What you'll be able to do

- Explain what a CPU, a register and an instruction set are, and how they work together to run a program.
- Read the main fields of `lscpu` output and say what each tells you about a machine.
- Describe the memory hierarchy (registers, caches, RAM and storage) and the trade-off between speed, size and persistence.
- Explain why caches and RAM matter for security, using Meltdown, Spectre and cold boot attacks as examples.
- Check a Linux machine's reported status for Meltdown and Spectre and explain what the result means.

## The CPU, registers and instruction sets

### The problem

A program on disk is just bytes. Something has to read those bytes as instructions and carry them out, billions of times a second. To understand how malware runs, how exploits take control of a program, or why a security patch targets the processor, you need a working picture of that something.

### The central processing unit

The **central processing unit (CPU)** is the chip that carries out a program's instructions. Each instruction is small: add two numbers, copy a value from memory, compare two values, jump to a different instruction. The CPU repeats a simple cycle: fetch the next instruction from memory, decode what it means, execute it, and move on to the next one.

Modern CPUs contain several **cores**, where each core is a complete processing unit that can run its own stream of instructions. A four-core CPU can work on four things at once. Many cores can also run two streams of instructions at once by sharing their internal parts; the operating system sees each stream as a separate logical CPU.

### Registers

A **register** is a tiny, extremely fast storage location inside the CPU itself. Registers hold the values the CPU is working on right now: the numbers being added, the memory address being read (every byte of memory has a numbered position, called its address), the result of a comparison. A 64-bit CPU has registers that each hold 64 bits (8 bytes).

One register deserves special attention: the **instruction pointer**, which holds the memory address of the next instruction to run. Whoever controls the instruction pointer controls what the CPU does next. Many exploits you'll study later in this course, especially memory corruption attacks (ones that abuse a programming mistake to overwrite memory a program relies on), are ultimately attempts to put an attacker's chosen address into it.

### Instruction sets

An **instruction set architecture (ISA)** is the list of instructions a CPU understands and the rules for encoding them as bytes. Software compiled for one ISA won't run on another without translation. The two you'll meet most often:

- **x86-64** (also called x64 or AMD64): used by most Intel and AMD processors in desktops, laptops and servers.
- **ARM64** (also called AArch64): used by most phones, Apple's M-series Macs and a growing number of cloud servers.

This matters for security in practical ways. A malware sample built for x86-64 won't run on an ARM64 phone. A malware analyst must know which ISA a file targets before trying to read its instructions. And a security update for one CPU family may not apply to another.

### Speculative execution, briefly

To go faster, modern CPUs don't wait to find out which way a program will go. When the program reaches a decision, such as an `if` statement, the CPU guesses the likely outcome and starts running instructions ahead of time. This is called **speculative execution**. If the guess was right, time is saved. If it was wrong, the CPU discards the results.

The CERT advisory on Meltdown and Spectre explains the catch: the CPU discards the results, but it doesn't undo the changes those instructions made to the cache. An attacker who measures how fast memory responds afterward can infer the discarded data. You'll learn what a cache is in the next section; for now, notice the pattern. A feature built for speed created a way to leak secrets.

### Worked example: reading the CPU report

Linux has a command that summarizes the CPU: `lscpu`. Its manual page says it gathers this information from sysfs and `/proc/cpuinfo`, which are files the kernel provides to describe the system. The kernel is the core of the operating system; the kernel boundary lesson later in this module covers it. `lscpu` prints over 40 lines. The `|` after `lscpu` sends its output into a second command, `grep`, a text filter you'll learn properly in Module 3. `grep -E` keeps only the lines that start with one of the listed names (inside the quotes, `^` means "at the start of a line" and each `|` means "or"), which drops the long Flags list and the processor's model name. Here is real output from WSL2 on a lab PC:

**Linux**

```bash
# Describe the processor, keeping only (grep -E) the lines for its architecture, address sizes, byte order, core counts, caches, virtualization and known vulnerabilities
lscpu | grep -E '^(Architecture|CPU op-mode|Address sizes|Byte Order|CPU\(s\)|Thread|Core|Socket|Virtualization|Hypervisor|L1d|L1i|L2|L3|Vulnerability)'
```

```text
Architecture:                            x86_64
CPU op-mode(s):                          32-bit, 64-bit
Address sizes:                           39 bits physical, 48 bits virtual
Byte Order:                              Little Endian
CPU(s):                                  16
Thread(s) per core:                      2
Core(s) per socket:                      8
Socket(s):                               1
Virtualization:                          VT-x
Hypervisor vendor:                       Microsoft
Virtualization type:                     full
L1d cache:                               256 KiB (8 instances)
L1i cache:                               256 KiB (8 instances)
L2 cache:                                2 MiB (8 instances)
L3 cache:                                16 MiB (1 instance)
Vulnerability Gather data sampling:      Unknown: Dependent on hypervisor status
Vulnerability Ghostwrite:                Not affected
Vulnerability Indirect target selection: Mitigation; Aligned branch/return thunks
Vulnerability Itlb multihit:             KVM: Mitigation: Split huge pages
Vulnerability L1tf:                      Not affected
Vulnerability Mds:                       Not affected
Vulnerability Meltdown:                  Not affected
Vulnerability Mmio stale data:           Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown
Vulnerability Old microcode:             Not affected
Vulnerability Reg file data sampling:    Not affected
Vulnerability Retbleed:                  Mitigation; Enhanced IBRS
Vulnerability Spec rstack overflow:      Not affected
Vulnerability Spec store bypass:         Mitigation; Speculative Store Bypass disabled via prctl
Vulnerability Spectre v1:                Mitigation; usercopy/swapgs barriers and __user pointer sanitization
Vulnerability Spectre v2:                Mitigation; Enhanced / Automatic IBRS; IBPB conditional; PBRSB-eIBRS SW sequence; BHI SW loop, KVM SW loop
Vulnerability Srbds:                     Unknown: Dependent on hypervisor status
Vulnerability Tsa:                       Not affected
Vulnerability Tsx async abort:           Mitigation; TSX disabled
Vulnerability Vmscape:                   Not affected
```

Read it line by line:

1. **Architecture: x86_64.** The ISA. Anything run here must be built for x86-64.
2. **CPU op-mode(s): 32-bit, 64-bit.** The CPU can run both older 32-bit and modern 64-bit programs.
3. **Address sizes.** How many bits the CPU uses for memory addresses. You'll meet the difference between physical and virtual addresses in the next lesson.
4. **Byte Order: Little Endian.** The endianness from the previous lesson. On this machine, the least significant byte of a multi-byte value is stored first. You'll need this when you read raw memory or network data later.
5. **CPU(s): 16** and **Thread(s) per core: 2, Core(s) per socket: 8.** A socket is the slot that holds one physical processor chip, and "thread" is this report's word for one of the instruction streams a core can run (the next lesson uses the word for a related software idea). Multiply the three lines: 1 socket x 8 cores x 2 threads gives the 16 logical CPUs the operating system sees. Running two streams on one core is called simultaneous multithreading, SMT for short. You'll see "SMT" in the Vulnerability lines below.
6. **Virtualization: VT-x.** The processor offers Intel's hardware support for running virtual machines.
7. **Hypervisor vendor: Microsoft, Virtualization type: full.** This system is a virtual machine running on Microsoft's hypervisor: WSL2 runs Linux in a lightweight virtual machine. The `lscpu` manual warns that inside a virtual machine, values such as cores per socket describe the guest's configuration and can differ from the real hardware. A VirtualBox guest usually shows fewer CPUs, because it gets only the ones you assign.
8. **The cache lines.** Sizes of the CPU's caches, covered in the next section. KiB, MiB and GiB are the binary size units: 1 KiB is 1,024 bytes, 1 MiB is 1,024 KiB and 1 GiB is 1,024 MiB. The `lscpu` manual says cache sizes are reported as a summary from all CPUs, so each size is a total. "256 KiB (8 instances)" means eight separate L1d caches, one per core, that add up to 256 KiB: 32 KiB each. The L2 line works the same way: 2 MiB across eight caches is 256 KiB each. The single L3 cache is 16 MiB, shared by all eight cores.
9. **The Vulnerability lines.** The Linux kernel reports its status for known hardware flaws. "Not affected" means the kernel considers this processor not vulnerable to that flaw. "Mitigation" followed by a description means the processor is affected and the kernel has a protection turned on. "Vulnerable" means the processor is affected and no protection is in effect. The kernel's Spectre documentation describes the same values in the files under `/sys/devices/system/cpu/vulnerabilities/`. Three of the lines are the 2018 flaws from the start of this lesson: "Meltdown", "Spectre v1" and "Spectre v2". Here Meltdown reads "Not affected" and both Spectre lines start with "Mitigation", so this processor is affected by both Spectre variants and the kernel's protections are on. The text after "Mitigation" names the protection; you don't need to decode it yet. The other lines are related processor flaws found after those three, and you read them the same way.

That last group is worth remembering. On a machine you're responsible for, a line that says "Vulnerable" is a finding to investigate. Inside a virtual machine you'll also see lines like those in the output above that say `Unknown: Dependent on hypervisor status` or `Vulnerable: Clear CPU buffers attempted, no microcode; SMT Host state unknown`. The kernel documentation explains that the guest can't see whether the host's processor microcode (the processor's own firmware, which an update can replace) carries the fix, or whether the host runs two threads per core, so it can't confirm the protection. Record the line and check the host: the host's operating system and firmware updates are what fix it.

### Check your understanding

1. What does the instruction pointer hold, and why does it matter so much to attackers?
2. A colleague tries to run a program built for x86-64 on an ARM64 server and it fails. Explain why in one or two sentences.
3. In the `lscpu` output above, what tells you the system is a virtual machine, and why does that make the "Core(s) per socket" line less trustworthy?

## Memory, storage and caches

### The problem

A computer's data lives in several places at once: inside the CPU, in memory chips and on a disk. Each place has a different speed, size and lifetime. Attackers and forensic investigators both care about exactly where a piece of data is, how long it stays there and who else can reach it. If you don't know the layers, you can't reason about either.

### Main memory

**Random access memory (RAM)** is the computer's main working memory. Running programs and the data they're using live there. RAM is much larger than the CPU's registers (gigabytes instead of bytes) but slower to reach.

RAM is **volatile**, meaning it needs power to keep its contents. When the computer turns off, the data in RAM is lost, but not instantly, which turns out to matter a great deal for security, as you'll see below.

### Storage

**Storage** is where data stays when the power is off: solid-state drives (SSDs), hard disk drives (HDDs) and USB drives. Storage is **non-volatile**. It's far larger than RAM and far slower. Programs sit in storage until you run them; then the operating system copies the parts it needs into RAM.

### Caches

The CPU can work far faster than RAM can deliver data. To avoid waiting, CPUs keep **caches**: small, very fast memories on the CPU chip that hold copies of recently used data from RAM. When the CPU needs a value, it checks the cache first. If the value is there, it gets it almost immediately. If not, it fetches it from RAM, which takes much longer, and keeps a copy in the cache for next time.

Caches come in levels:

- **L1** is the smallest and fastest, private to each core. It's often split into an instruction cache (L1i) and a data cache (L1d).
- **L2** is larger and a little slower.
- **L3** is larger still and usually shared by all cores on the chip.

The lab machine's `lscpu` output above showed totals: 256 KiB of L1d, 256 KiB of L1i and 2 MiB of L2, each spread over 8 caches, plus one 16 MiB L3. Per core that is 32 KiB L1d, 32 KiB L1i and 256 KiB L2. Compare that to its RAM, which you'll see in gigabytes in the worked example.

### The memory hierarchy

Put it together and you get the **memory hierarchy**: a stack of storage layers that trade speed for size.

| Layer | Where | Speed | Size | Keeps data without power? |
| --- | --- | --- | --- | --- |
| Registers | Inside each core | Fastest | Bytes | No |
| Caches (L1, L2, L3) | On the CPU chip | Very fast | Kilobytes to megabytes | No |
| RAM | Memory chips on the motherboard | Fast | Gigabytes | No |
| Storage | SSD, HDD, USB | Slowest | Hundreds of gigabytes to terabytes | Yes |

Data moves up the hierarchy when it's needed and down when it isn't. A secret, such as a password or an encryption key, may pass through all four layers while a program uses it.

![The memory hierarchy from storage up through RAM and the caches to the registers, with a secret copied up each layer while a program uses it, and the cold boot attack reading what is left in RAM](assets/02-02-secret-path.svg)

### Why each layer matters for security

- **Caches leak through timing.** Because a cached value comes back faster than an uncached one, a program that measures how long memory reads take can learn what another program recently touched. That's the side channel Meltdown and Spectre used. The CERT advisory notes that systems shared by many users, such as cloud servers, faced the greatest risk, because an attacker's code may run on the same CPU as a victim's.
- **RAM holds secrets in plain form.** Encryption scrambles data so that only someone holding the right key, a secret value, can turn it back (Module 9 covers how). Disk encryption does this to a whole drive. Encryption keys, passwords and decrypted documents sit in RAM while programs use them. A 2008 study led by Princeton researchers, presented at the USENIX Security Symposium, showed that RAM keeps its contents for several seconds after power is lost, even at room temperature, and much longer when the chips are cooled. The researchers used this "cold boot" attack to recover disk encryption keys and defeat five disk encryption products of the time: BitLocker, FileVault, TrueCrypt, and Linux's dm-crypt and Loop-AES.
- **RAM is also evidence.** The same property helps defenders. Investigators capture a computer's memory before shutting it down, because running malware, open network connections and keys may exist only there. You'll learn how in the digital forensics module.
- **Storage remembers.** Data on storage survives reboots, and deleted files often aren't truly gone: deleting usually removes the record of where a file's data is, not the data itself. That's why a drive must be sanitized (its old data made unrecoverable), not just emptied, before it leaves your control. NIST's current guideline for this is SP 800-88 Revision 2, published in September 2025. It notes that SSDs can hold more storage cells than the operating system can address, so overwriting an SSD doesn't reliably reach all old data. Disk encryption protects storage when a device is lost or stolen.

### Worked example: where does Northstar's secret live?

A Northstar researcher opens an encrypted research archive on her laptop and types its password. Trace where the password and the decryption key go, using the hierarchy.

1. **Storage.** The archive is on the laptop's SSD, encrypted. Without the key, the bytes on disk are unreadable. A thief who takes the SSD alone gets nothing useful.
2. **RAM.** When she types the password, the program loads it into RAM, derives the decryption key and keeps the key in RAM while the archive is open. The decrypted files she's reading are in RAM too.
3. **Caches and registers.** Each time the program decrypts a block, parts of the key move into the CPU's cache and registers while the CPU works on them.

Now ask the defender's questions:

- **Laptop stolen while powered off for an hour:** the RAM has lost its contents, and the archive on disk is still encrypted. Low risk.
- **Laptop grabbed while running and unlocked:** the key is in RAM. Someone with physical access and the right tools could try to capture it. Higher risk.
- **Laptop locked or asleep:** the key is still in RAM. The cold boot researchers found that locking the screen or putting a laptop to sleep does not protect the contents of memory, and that powering off completely does, with one exception they named: encryption that unlocks the disk by itself at power-on, with no PIN or password, such as BitLocker in its basic TPM-only mode, loads the key into RAM again as soon as anyone switches the laptop back on. Lock a device when you step away from it; shut down one you leave unattended or travel with.
- **Malicious code running on the same machine:** if the processor is vulnerable and unpatched, a side channel through the cache could leak secrets across programs. Patching the operating system and processor firmware is the defense.

Now look at the real memory and storage on the lab machine. `free` reports memory use, and `-h` scales the numbers to readable units such as Mi and Gi (its way of writing MiB and GiB):

**Linux**

```bash
# Report RAM in use and free; -h prints sizes in readable units
free -h
```

```text
               total        used        free      shared  buff/cache   available
Mem:            15Gi       736Mi        13Gi       4.1Mi       1.3Gi        14Gi
Swap:          4.0Gi          0B       4.0Gi
```

- **total 15Gi:** the usable RAM this system sees, about 15 gibibytes. In WSL2 that is the share given to the Linux virtual machine, not the whole PC: Microsoft's documentation says the default is 50% of the Windows machine's memory. Compare that to the 16 MiB L3 cache: RAM is roughly 960 times larger.
- **used** and **free:** RAM in use by programs, and RAM not used at all.
- **shared:** memory used mostly by temporary files kept in RAM. You can ignore it for now.
- **buff/cache:** RAM the operating system is using to keep copies of recently read files, a cache of storage held in RAM. It's freed when programs need the memory.
- **available:** how much RAM programs could get without the system running low.
- **Swap 4.0Gi:** this machine has 4 GiB of swap, disk space the operating system can use as overflow for RAM. Data from RAM, including secrets, can end up written there.

**Linux**

```bash
# List storage (block) devices: -i draws the tree with plain characters, -o picks the columns to show
lsblk -i -o NAME,SIZE,RO,TYPE,MOUNTPOINTS
```

```text
NAME   SIZE RO TYPE MOUNTPOINTS
sda  722.9M  1 disk 
sdb     97M  1 disk /usr/lib/linux-tools/6.18.54.1-microsoft-standard-WSL2
                    /usr/src/linux-headers-6.18.54.1-microsoft-standard-WSL2
sdc      4G  0 disk [SWAP]
sdd      1T  0 disk /mnt/wslg/distro
                    /
```

`lsblk` lists block devices, which are storage devices. `-i` draws the tree with plain characters and `-o` picks the columns. Each `disk` row is a whole device. On a VM or a PC you'll also see `part` rows, the partitions on a disk; WSL2's Linux has none, because Windows hands it whole virtual disks. Disk `sdd` is mounted at `/`, the root of the filesystem. Its 1T is the virtual disk's maximum size, not space in use: Microsoft's WSL documentation says the disk grows as you use it, up to 1 TB by default. `sdc` is swap, and the `RO` column is 1 for `sda` and `sdb`, meaning they're read-only. You'll learn about partitions and mounts in the filesystems lesson of this module.

Finally, the size of one unit of data the cache moves at a time. `getconf` prints one system configuration value by name, and this name asks for the line size of the level 1 data cache in bytes.

**Linux**

```bash
# Print the size in bytes of one cache line in the CPU's level 1 data cache
getconf LEVEL1_DCACHE_LINESIZE
```

```text
64
```

The CPU moves data between RAM and its cache in fixed-size blocks called cache lines; on this machine, each is 64 bytes. Cache side-channel attacks work at this level: they detect which cache lines a victim touched.

### Check your understanding

4. Put these in order from fastest to slowest: RAM, L2 cache, SSD, registers, L1 cache.
5. A colleague says disk encryption makes a stolen laptop's data safe, full stop. Explain what the cold boot research showed about that.
6. A developer is sure a password their program keeps only in RAM can never reach the disk. Explain how swap could prove them wrong.

## Common mistakes

**Thinking "hardware problem" means "nothing to patch."** Meltdown and Spectre were flaws in processors, yet the fixes were operating system updates, processor microcode updates and application changes. Hardware flaws still go through your patch process.

**Assuming RAM is wiped the instant power goes off.** It isn't. Contents fade over seconds, and longer when cold. Treat a running or recently running machine as holding secrets in memory.

**Trusting VM hardware numbers as the real machine.** Inside a virtual machine, `lscpu` reports what the guest was given, and its own manual warns that some values can be wrong. Check the Hypervisor vendor line before drawing conclusions about the physical hardware.

**Confusing cache with storage.** The CPU cache is tiny, fast and volatile, on the processor chip. Storage is huge, slow and persistent. The "buff/cache" in `free` is a third thing again: RAM used to cache files. Use the precise name.

**Ignoring the ISA when handling files.** A program or malware sample targets a specific instruction set. Always check what it was built for before running or analyzing it.

## Try it

This exercise takes about 30 minutes. Use your WSL2 terminal, your own Linux machine, a Linux VM from your lab or a free browser environment from [Building a safe practice lab](../01_Security_orientation/01-07_practice-lab.md) (Lesson 1.7). If you have none of these yet, use the output shown in this lesson as your supplied data. Every command here only reads information: none changes your system or needs `sudo`. Keep your answers in a notes file, because part 7 turns them into an evidence note.

**Part 1: Identify the processor.**

- **Purpose:** practise reading the instruction set, byte order and CPU counts from `lscpu`.
- **Do:** run the long `lscpu | grep -E ...` command from the first worked example, copied exactly. Then run `lscpu | grep 'Model name'`. Write down Architecture, Byte Order, CPU(s), Thread(s) per core, Core(s) per socket, Socket(s) and Model name. Add one sentence saying why a program built for a different instruction set would not run on this machine.
- **Expected:** Architecture reads `x86_64` on an Intel or AMD machine and `aarch64` on an ARM64 one. Sockets times cores per socket times threads per core equals CPU(s).
- **If it differs:** if the multiplication doesn't match, look for a Hypervisor vendor line. Inside a VM the manual warns these counts can be wrong, so record what you see and say it came from a guest. If `lscpu` isn't available in a browser terminal, use the lesson's output.

**Part 2: Decide whether you're looking at real hardware.**

- **Purpose:** know whether your numbers describe a physical machine or a guest.
- **Do:** in the part 1 output, look for the lines Hypervisor vendor and Virtualization type.
- **Expected:** WSL2 shows `Hypervisor vendor: Microsoft`. Another kind of VM shows its own vendor name. A physical machine has no Hypervisor vendor line.
- **If it differs:** a browser terminal may be a container, not a VM, and can show the provider's hardware with or without that line. Write down what kind of environment you ran in and treat the numbers as the provider's, not yours.

**Part 3: Work out your cache sizes per core.**

- **Purpose:** practise the memory hierarchy and the totals that `lscpu` prints.
- **Do:** take the L1d, L1i, L2 and L3 lines from part 1. Divide each size by its number of instances. Then run `getconf LEVEL1_DCACHE_LINESIZE`.
- **Expected:** on the lab machine, 256 KiB over 8 instances is 32 KiB of L1d per core, 2 MiB over 8 is 256 KiB of L2 per core, and one 16 MiB L3. Each level is larger than the one before it. The lab machine's cache line size is 64 bytes.
- **If it differs:** some VMs and browser terminals report no cache lines, or `getconf` prints 0 or nothing. Write "not reported". Don't guess a value.

**Part 4: Check the Meltdown and Spectre status.**

- **Purpose:** find the kernel's status for the 2018 flaws on a machine and say what it means.
- **Do:** run `lscpu | grep -E '^Vulnerability (Meltdown|Spectre)'`. Then run `cat /sys/devices/system/cpu/vulnerabilities/meltdown` (`cat` prints a file's contents). Last, read every Vulnerability line from part 1 and list any that contain "Vulnerable" or "Unknown".
- **Expected:** three lines: Meltdown, Spectre v1 and Spectre v2. Each should read "Not affected" or start with "Mitigation". The file holds the same status as the Meltdown line, because `lscpu` reads these files. Where a file says "Mitigation:" with a colon, `lscpu` prints "Mitigation;".
- **If it differs:** a line that says "Vulnerable" is a finding to record. In WSL2 or another VM, "Unknown" lines and a "Vulnerable ... SMT Host state unknown" line are common: record them and follow up on the host. If there are no Vulnerability lines or the folder is missing, write "status not reported". That is not the same as "not vulnerable".

**Part 5: Measure RAM and swap.**

- **Purpose:** compare RAM with the cache layer above it in the hierarchy.
- **Do:** run `free -h`. Write down the total on the Mem row and the total on the Swap row. Convert the RAM total to MiB (multiply GiB by 1,024) and divide it by your L3 size in MiB.
- **Expected:** on the lab machine, 15 GiB is 15,360 MiB, and 15,360 divided by 16 is 960. Your ratio will usually be in the hundreds or thousands.
- **If it differs:** a Swap total of `0B` means the system has no swap. A Mem total shown in Mi is already in MiB. In WSL2 the total is the VM's share, about half of the PC's RAM by default, so it won't match what Windows reports.

**Part 6: Find the storage behind `/`.**

- **Purpose:** connect the storage layer to a real device and see the difference between a disk's size and the space in use.
- **Do:** run `lsblk -i -o NAME,SIZE,RO,TYPE,MOUNTPOINTS` and find the row that has `/` alone under MOUNTPOINTS. Then run `df -h /`, which reports the space on the filesystem that holds `/`.
- **Expected:** one `lsblk` row, a disk or a partition, with `/`. `df -h /` prints one row with the size, the space used, the space available and the percentage used. In WSL2 the `lsblk` size is the virtual disk's maximum, and the `df` used figure is what you have actually stored.
- **If it differs:** in a container or browser terminal `lsblk` may show no row with `/`. Use the `df -h /` row and note that the device wasn't visible.

**Part 7: Trace a secret, then write the evidence note.**

- **Purpose:** explain why RAM and caches matter for security, and record your findings the way a defender would.
- **Do:** a Northstar researcher's laptop has an encrypted disk. For each state, write one sentence naming where the disk's key is and the main risk: (a) powered off since yesterday, (b) asleep with the lid closed, (c) running, with a `lscpu` line that says "Vulnerable". Then write a three-sentence evidence note: what you ran, where and when (with the time zone); what the Meltdown and Spectre lines said; and what you'd do next if any line said "Vulnerable".
- **Expected:** your three sentences use the layer names from the memory hierarchy table. Your note states only what the output showed and keeps the next step separate.
- **If it differs:** compare with the answers below. If your note says "the machine is safe", rewrite it: the output shows the kernel's reported status, which is an observation, not proof.

## Summary

- The CPU fetches, decodes and executes instructions; cores run separate instruction streams, and each core can appear as more than one logical CPU.
- Registers are tiny storage inside the CPU; the instruction pointer decides what runs next, which is why attackers target it.
- An instruction set architecture, such as x86-64 or ARM64, defines the instructions a CPU understands; software must match it.
- The memory hierarchy runs from registers through L1, L2 and L3 caches to RAM and storage, trading speed for size.
- RAM and caches are volatile, but RAM keeps data for seconds after power loss, which the cold boot attack exploited.
- Meltdown and Spectre used speculative execution and cache timing to leak data, and needed software and firmware patches.
- `lscpu` reports the ISA, cores, caches and the kernel's status for known CPU vulnerabilities; `free -h` and `lsblk` show RAM and storage.

### Key terms

- **Central processing unit (CPU):** The chip that carries out a program's instructions.
- **Cores:** Complete processing units inside a CPU, each able to run its own stream of instructions.
- **Register:** A tiny, very fast storage location inside the CPU holding values it is working on now.
- **Instruction pointer:** The register holding the memory address of the next instruction to run.
- **Instruction set architecture (ISA):** The set of instructions a CPU understands and how they are encoded as bytes.
- **Speculative execution:** A CPU running instructions ahead of time based on a guess, then discarding the results if the guess was wrong.
- **Random access memory (RAM):** The computer's main working memory, holding running programs and their data.
- **Volatile:** Needing power to keep data.
- **Storage:** Devices that keep data without power, such as SSDs, hard drives and USB drives.
- **Non-volatile:** Keeping data without power.
- **Caches:** Small, fast memories on the CPU chip holding copies of recently used data from RAM.
- **Memory hierarchy:** The layers of registers, caches, RAM and storage that trade speed for size.

## Check your answers

1. **The address of the next instruction.** Whoever controls it controls what the CPU runs next, so many exploits aim to place an attacker-chosen address in it.
2. **The program's instructions are encoded for the x86-64 instruction set, and an ARM64 CPU doesn't understand them.** Software must be built for the ISA of the CPU that runs it, or translated.
3. **The "Hypervisor vendor: Microsoft" line.** Inside a VM, `lscpu` reports what the guest was given, and its manual warns that values like cores per socket can be wrong for the real hardware.
4. **Registers, L1 cache, L2 cache, RAM, SSD.** Speed drops and size grows as you move down the hierarchy.
5. **Because disk encryption keys sit in RAM while the disk is unlocked.** The researchers recovered keys from memory that hadn't yet faded, which defeated the encryption without breaking it.
6. **Swap is disk space the operating system uses as overflow for RAM.** When RAM fills up, the operating system can move memory contents, including a password, out to swap on disk.

**Try it answers.**

1. Answers depend on your machine. On the lab machine in this lesson: x86_64, Little Endian, 16 CPUs, 2 threads per core, 8 cores per socket, 1 socket, and 1 x 8 x 2 = 16 (the lesson's output leaves out the model name). A program built for another instruction set won't run because its instructions are encoded for a CPU that understands a different set.
2. A "Hypervisor vendor" line means a VM. A physical machine has no such line. On the lab machine the line reads Microsoft, because WSL2 is a VM.
3. On the lab machine: L1d 256 KiB over 8 instances is 32 KiB per core, L1i the same, L2 2 MiB over 8 instances is 256 KiB per core, and one shared 16 MiB L3. The cache line size is 64 bytes.
4. On a patched, current physical system you'd expect "Not affected" or "Mitigation" for Meltdown, Spectre v1 and Spectre v2. On the lab machine: Meltdown "Not affected", Spectre v1 and v2 "Mitigation". Any "Vulnerable" line is a finding. In WSL2 or another VM, "Unknown" lines and a "Vulnerable ... no microcode; SMT Host state unknown" line are common, as in this lesson: the guest can't see the host, so the follow-up is on the host.
5. On the lab machine: 15 GiB of RAM and 4.0 GiB of swap. 15 GiB is about 15,360 MiB, roughly 960 times the 16 MiB L3 cache.
6. On the lab machine, the whole disk `sdd` (no partition) is mounted at `/`, a virtual disk that can grow to 1 TB. On a VM or a PC you'll usually see a partition, such as `sda1`, mounted at `/`. The `df -h /` used figure is far smaller than 1 TB because the virtual disk only grows as you store data.
7. (a) Powered off since yesterday: RAM has lost the key and storage holds only encrypted data, so the risk is low. (b) Asleep: RAM is still powered and still holds the key, so someone with physical access could try to capture it; shut it down fully before leaving it. (c) Running with a "Vulnerable" line: the key is in RAM and passes through the caches and registers, so malicious code on the same machine might leak it through a side channel; check for operating system and firmware updates. A strong note, for example: "lscpu in WSL2 on 2026-11-08 reports Meltdown: Not affected, Spectre v1/v2: Mitigation, and Mmio stale data: Vulnerable, no microcode, SMT Host state unknown. Next I'd check the Windows host for pending OS and firmware (microcode) updates and escalate to the system owner."

## Sources and further reading

Sources and facts checked as of October 29, 2026. Versions, defaults, dates and prices change; recheck anything time-sensitive before relying on it.


- CERT Coordination Center, [Vulnerability Note VU#584653: CPU hardware vulnerable to side-channel attacks](https://www.kb.cert.org/vuls/id/584653) (published January 4, 2018; CVE-2017-5715, CVE-2017-5753, CVE-2017-5754).
- The Meltdown and Spectre researchers, [Meltdown and Spectre](https://meltdownattack.com/) (research site, papers and CVE list).
- The Linux kernel documentation, [Spectre side channels](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/spectre.html) (sysfs status files and their values) and [Hardware vulnerabilities](https://docs.kernel.org/admin-guide/hw-vuln/index.html).
- Linux manual page, [lscpu(1)](https://man7.org/linux/man-pages/man1/lscpu.1.html) (data sources and virtual machine caveats).
- The Linux kernel documentation, [MMIO Stale Data](https://docs.kernel.org/admin-guide/hw-vuln/processor_mmio_stale_data.html) (accessed November 8, 2026): "no microcode" and "SMT Host state unknown" in a VM.
- Microsoft Learn, [How to manage WSL disk space](https://learn.microsoft.com/en-us/windows/wsl/disk-space) (last updated February 5, 2025; accessed November 8, 2026): the WSL 2 virtual disk grows as needed up to a 1 TB default maximum.
- Microsoft Learn, [Advanced settings configuration in WSL](https://learn.microsoft.com/en-us/windows/wsl/wsl-config) (last updated October 16, 2026; accessed November 12, 2026): the WSL 2 VM gets 50% of the Windows machine's memory by default.
- NIST, [SP 800-88 Rev. 2, Guidelines for Media Sanitization](https://csrc.nist.gov/pubs/sp/800/88/r2/final) (September 2025; supersedes Rev. 1): sanitizing storage, and why overwriting does not reach all data on flash media with spare capacity.
- The Linux kernel documentation, [sysfs-devices-system-cpu](https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-devices-system-cpu) (accessed November 12, 2026): meaning of "Not affected", "Vulnerable" and "Mitigation" in the vulnerabilities files.
- Linux manual pages, [free(1)](https://man7.org/linux/man-pages/man1/free.1.html), [lsblk(8)](https://man7.org/linux/man-pages/man8/lsblk.8.html) and [df(1)](https://man7.org/linux/man-pages/man1/df.1.html) (accessed November 12, 2026): columns and the `-h`, `-i` and `-o` options.
- All command output in this lesson was captured on WSL2 Ubuntu 24.04 as the user `learner` on November 8, 2026. The CPU, memory and disk numbers describe that machine. The Try it commands were run there again on November 12, 2026.
- J. Alex Halderman and others, [Lest We Remember: Cold Boot Attacks on Encryption Keys](https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman_html/) (USENIX Security Symposium, 2008).
- Further reading: Intel, [Intel 64 and IA-32 Architectures Software Developer Manuals](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html), the full reference for the x86-64 instruction set.

---

Previous: [How computers represent data](02-01_data-representation.md) (Lesson 2.1)

[Module 2 overview](00_Module_overview.md)

Next: [Processes, threads and memory](02-03_processes-and-memory.md) (Lesson 2.3)
