# Lesson 17.5: Memory forensics

Module 17: Digital forensics · about 135 minutes · status: reviewed · facts checked 2026-11-15

## Why this matters

On December 13, 2020, FireEye published its first analysis of the SolarWinds supply-chain compromise. Among the tools the attackers used was one FireEye named TEARDROP and described as a memory-only dropper. It ran as a Windows service, read a file named like a JPG image (FireEye thought it likely had a fake JPG header), decoded a payload embedded in its own code, and loaded that payload straight into memory. CISA's later malware analysis report agrees that TEARDROP ran as a service and loaded its payload into memory, and adds that the payload was embedded in TEARDROP itself. A disk image of an affected server would show a service and an odd image file. The decoded code that actually ran existed only in memory, and it was gone the moment the machine was switched off.

That's why [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2) put memory near the top of the order of volatility. But capturing memory is only half the job. A memory image is gigabytes of raw bytes with no folders and no file names. This lesson is about getting answers out of it: what was running, what started what, which connections were open, and where code sat that no file on disk explains. And, as always, about what those answers can and can't show.

## Before you start

This lesson builds on these:

- Memory images, live acquisition and the order of volatility, from [Acquiring disks and memory](17-02_acquisition.md) (Lesson 17.2).
- Processes, parent and child processes and process IDs, from [Processes, services and persistence points](../07_Windows/07-04_windows-services.md) (Lesson 7.4), and virtual memory and pages, from [Processes, threads and memory](../02_How_computers_work/02-03_processes-and-memory.md) (Lesson 2.3).
- Windows artifacts on portal01: the `PortalUpdater` service and the `PortalSync` task, from [Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4).
- Hash verification and working copies, from [Handling evidence you can defend](17-01_evidence-handling.md) (Lesson 17.1).
- A terminal: WSL2 Ubuntu 24.04 (or an Ubuntu 24.04 VM) as an ordinary user, with Python 3 and GNU `strings`; nothing in this lesson needs root or the network, except installing `strings` where it's missing and the optional Volatility 3 install, each marked where it appears. Tested on Ubuntu 24.04 under WSL2 with Python 3.12.3.
- For Part 5 only: the [Windows 11 lab VM](../../Reference_Library/Lab_Setup/70_windows11.md) in VirtualBox. Building it takes about three hours, most of it waiting. To check that you have it, run `VBoxManage list vms` on Windows, in VirtualBox's folder. Without the VM, read Part 5 and the third worked example, which shows the same plugins' real output.

`strings` comes in the binutils package. WSL2's Ubuntu 24.04 has it, but the course's Ubuntu Desktop and Server lab guests don't: check with `strings --version`. If it's missing, install it. This changes the system, needs sudo and the network, and is for WSL2 or the lab guest only:

**Linux**
```
# Install binutils
sudo apt install binutils
```

You read Python in this lesson. [Reading Python and Bash scripts](../03_Linux_fundamentals/03-09_reading-python-and-bash-scripts.md) (Lesson 3.9) shows how.

## What you'll be able to do

- Explain why a memory image needs structure-aware analysis, and what a symbol table gives the analysis tool.
- Run a strings search on a memory image correctly, including Windows' UTF-16 text, and say what it can't tell you.
- Describe what Volatility 3's main Windows plugins report, and choose the ones that answer a given question.
- Interpret disagreements between walking the process list and scanning for process records.

## Analyzing a memory image with Volatility 3

### The problem

On November 4, before taking `netstat` and `tasklist` output ([Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4)), Joe Doe (`jdoe`) captured portal01's memory with WinPmem at 13:12 UTC and recorded its SHA-256 straight away, so every later copy can be checked against it. The image holds the state of every process at that moment. Jordan Lee (`jlee`) wants to know three things: what was running on portal01, whether anything was running that the system's own process list didn't show, and whether there's evidence of the scheduled `PortalSync` runs beyond the event log. None of that is written anywhere in the image as a sentence. It has to be reconstructed from the operating system's own data structures.

### Bytes with no labels

**Memory forensics** is the analysis of a captured copy of a computer's memory to reconstruct the system's state at that moment: processes, their command lines, loaded code, network connections, open files and data that never reached disk. It answers questions disk forensics can't, such as what was running and what a process was doing, but it shows one moment only, and nothing earlier unless traces happen to survive.

Windows keeps track of its own state in kernel data structures: one record per process, holding its ID, its parent's ID, its name, its start and exit times and pointers to its memory and handles, with every active process linked into a list. Linked means each record holds a pointer to the next one: a number that is the memory address where the next record starts. A tool that knows where the list begins (its head) can follow those pointers from record to record until it reaches the end. To read those records, a tool needs to know exactly where each field sits, and that changes from one Windows build to the next. That's what a **symbol table** is: a description of an operating system build's data structures and the addresses of its key variables, which lets an analysis tool interpret raw memory from that build.

**Volatility 3** is a free, open-source memory forensics framework, written in Python, that uses symbol tables to analyze memory images from Windows, Linux and macOS through plugins. Its documentation explains that for Windows it identifies the exact kernel build from the image and, if it doesn't already have the matching symbol table, downloads Microsoft's debugging symbols for that build and converts them, so for Windows images it usually just works (with internet access the first time). Volatility 3 stores its symbol tables as JSON files. For Linux and macOS, the table has to be built, with a tool called dwarf2json, from that exact kernel's debugging information, and Volatility 3 only uses a table whose kernel version banner matches the one in the image. If you can't find that debugging information, analysis may not be possible. That's a practical reason to plan Linux memory work before an incident, not during one.

Volatility 3 is a Python package on PyPI. Ubuntu 24.04 refuses `pip install` into the system Python with an `externally-managed-environment` error (PEP 668), so it goes into a virtual environment, and a fresh WSL2 Ubuntu may first need the `python3.12-venv` package that `python3 -m venv` depends on. This lesson was checked against version 2.28.2, the current release on PyPI on November 13, 2026. Installing is optional: the Volatility output in this lesson's last worked example was captured for you from a Windows 11 lab VM, and no exercise depends on the install. If you want it for your own Windows lab, the commands below need the network, and the first one changes the system; run them only in WSL2 or the lab guest:

**Linux**
```
# Install the Python venv module
sudo apt install python3.12-venv
# Make a virtual environment in ~/vol3
python3 -m venv ~/vol3
# Install the pinned Volatility version into it
~/vol3/bin/pip install volatility3==2.28.2
# Print the help text, which proves Volatility runs
~/vol3/bin/vol -h
```

If you can't install (no sudo or no network), skip it and read the table below instead. The install puts a `vol` command in the environment (here `~/vol3/bin/vol`), and `vol -h` lists its options and plugins. These are its core Windows plugins; each command takes the image file with `-f`:

| Command | What it reports |
|---|---|
| `vol -f portal01.raw windows.info` | The Windows version and build, and whether the tool could make sense of the image at all. Run it first. |
| `vol -f portal01.raw windows.pslist` | Processes, found by walking the kernel's list of active processes. |
| `vol -f portal01.raw windows.psscan` | Processes, found by scanning all of memory for process records. |
| `vol -f portal01.raw windows.pstree` | Processes arranged by parent and child, built from the same list walk as `windows.pslist`, so an unlinked process doesn't appear. |
| `vol -f portal01.raw windows.cmdline` | Each process's command line. |
| `vol -f portal01.raw windows.netscan` | Network connections and listening ports found by scanning memory. |
| `vol -f portal01.raw windows.malware.malfind` | Process memory regions that may contain injected code. |

The plugins' source code shows the two strategies behind them. `windows.pslist` starts at the kernel's list head and follows each process record's links to the next. `windows.psscan` and `windows.netscan` use **pool scanning**: searching raw memory for the tags Windows writes in front of its kernel allocations and checking each match looks like a real record. The Windows kernel takes memory for its own records from areas called pools, the kernel's version of a program's heap, and puts a small header in front of each allocation that includes a four-character tag naming what it holds. On Windows 8 and later, process records are tagged `Proc`. Walking is fast and shows what the system itself considered active. Scanning is slower but also finds records that are no longer linked in: processes that have exited and whose memory hasn't been reused yet, and processes deliberately unlinked to hide them.

`windows.malware.malfind` (called `windows.malfind` before Volatility 3 version 2.26.2 of September 2025; the old name still works in 2.28.2 as a deprecated alias, but its source sets a removal date of June 7, 2026, which has already passed, so use the new name) looks for regions of a process's memory that are both writable and executable, or otherwise look like code that wasn't loaded from a file, which is where injected code tends to sit. How code gets injected is [Malware behaviors](../26_Malware_analysis/26-03_malware-behaviors.md) (Lesson 26.3)'s subject. Here, the point is that malfind's output is a list of candidates: programs that generate code as they run, such as .NET applications and browsers, produce the same pattern legitimately, so every hit needs explaining before it becomes a finding. Recent Volatility releases also keep their malware-related plugins in a `windows.malware` group; `vol -h` lists the plugin names your version has.

One more limit applies to every memory image taken from a running machine. **Memory smear** is the inconsistency in a memory image caused by memory changing while it's being copied: a capture tool reads gigabytes over seconds or minutes, and the system keeps running, so a pointer read early can lead to a record that was overwritten by the time it was read. Smear produces odd results, such as broken lists and records that make no sense, with no attacker involved. Treat one strange record with caution; look for corroboration before calling it hiding.

These plugins were run for this lesson on a memory image of a Windows 11 lab VM. The two worked examples that follow use small models you can run yourself, so you know what to look for; the third shows the real output, including three results that don't match the tidy picture above.

### Worked example: what strings can and can't tell you

Before reaching for Volatility, many analysts run a quick search over the raw image for text such as addresses and file names. It's fast and needs nothing but the image. The script below builds a 4 MiB made-up file standing in for portal01's memory image (a real one would be as large as the server's memory), with three pieces of text placed in it the way Windows stores them, then records its hash:

**Linux**

```bash
# Make the lab folder and move into it (-p: no error if it already exists)
mkdir -p ~/m17lab/mem && cd ~/m17lab/mem
# Write make-memsample.py: makes portal01-mem.bin, 4 MiB of made-up bytes standing in for a memory image, with a few strings placed as Windows stores them
cat > make-memsample.py <<'EOF'
#!/usr/bin/env python3
"""Teaching builder for Lesson 17.5: writes portal01-mem.bin, 4 MiB of made-up bytes
standing in for a memory image (a real one is as large as the machine's RAM), with a
few strings placed the way Windows stores them. Same bytes every run."""
import random

rng = random.Random(17)
data = bytearray(rng.getrandbits(8) for _ in range(4 * 1024 * 1024))
PLACED = [
    (0x0a1340, 'powershell.exe -NoProfile -WindowStyle Hidden -File C:\\ProgramData\\PortalSync\\sync.ps1'.encode('utf-16-le')),
    (0x1c0f88, 'C:\\ProgramData\\PortalSync\\updater.exe'.encode('utf-16-le')),
    (0x2b7a10, b'POST /api/sync HTTP/1.1\r\nHost: 203.0.113.77\r\nContent-Length: 312\r\n\r\n'),
]
for offset, raw in PLACED:
    data[offset:offset + len(raw) + 2] = raw + b'\x00\x00'
open('portal01-mem.bin', 'wb').write(data)
print('wrote portal01-mem.bin, %d bytes' % len(data))
EOF
# Build the sample
python3 make-memsample.py
# Hash it; tee shows the hash and saves it in portal01-mem.sha256
sha256sum portal01-mem.bin | tee portal01-mem.sha256
```

```text
wrote portal01-mem.bin, 4194304 bytes
3fad6a002891a113e87a0121c8ebdc4621c8fe0eec482fdc14854d865951c46b  portal01-mem.bin
```

How the builder works: `random.Random(17)` is a random-number generator started from a fixed seed, so it makes the same 4 MiB of noise every run, and your hash should match the one above exactly. `.encode('utf-16-le')` turns text into UTF-16 bytes (explained next). The loop writes each piece of text at its offset, given in hexadecimal (`0x0a1340` is 660288 in decimal), followed by two zero bytes, which end a UTF-16 string. The HTTP request is written as plain one-byte ASCII instead, the way it travels on the network.

Now search it twice: once for ordinary ASCII text, once for UTF-16 little-endian text (`-e l`), which is how Windows stores most strings internally. UTF-16 is a Unicode encoding that uses two bytes for each ordinary character; little-endian (LE) puts the low byte first, so `A` is stored as the bytes 41 00. Plain `strings` looks for runs of one-byte characters, so it skips text with a zero byte after every letter. The other options: `-a` scans the whole file, `-t d` prints each string's byte offset in decimal, and since no `-n` is given, strings keeps only runs of at least 4 characters, its default minimum length:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/mem
# Print a heading
echo '== ASCII strings'
# Find one-byte text runs in the whole file (-a) with their decimal offsets (-t d); keep the attacker's IPs and PortalSync
strings -a -t d portal01-mem.bin | grep -E '203\.0\.113\.|PortalSync'
# Print a heading
echo '== UTF-16LE strings'
# The same search for UTF-16 little-endian text (-e l), how Windows stores most strings
strings -a -t d -e l portal01-mem.bin | grep -E '203\.0\.113\.|PortalSync'
```

```text
== ASCII strings
2849321 Host: 203.0.113.77
== UTF-16LE strings
 660288 powershell.exe -NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1
1838984 C:\ProgramData\PortalSync\updater.exe
```

The ASCII search finds an HTTP request header naming `203.0.113.77`, at offset 2849321 rather than 2849296 (`0x2b7a10`), where the builder put the request. The first line, `POST /api/sync HTTP/1.1`, takes 25 bytes with its two-byte line ending; `strings` ends a string at each line break, and `grep` kept only the Host line. The UTF-16 search finds a PowerShell command line running `sync.ps1` from `C:\ProgramData\PortalSync` and the path to `updater.exe`. Search only one encoding and you miss half of it: an analyst who ran plain `strings` would have found the address and concluded there was nothing about PortalSync in memory.

But look at what the output doesn't say. Which process held the HTTP request? Was the PowerShell command line from a process still running, one that had exited, or an old copy in freed memory? Is offset 2849321 in `updater.exe`'s memory, the kernel's or nobody's? A strings search can't say, because a memory image is a dump of physical memory, and physical pages belong to whichever process the kernel gave them to, in no particular order. It's a quick way to find leads. Attributing them takes the structure-aware analysis that Volatility does.

### Worked example: walking versus scanning

The teaching model below shows why `windows.pslist` and `windows.psscan` can disagree. It isn't Windows: it builds a small block of made-up "kernel memory" with one record per process, each tagged `Proc` and linked to the next, matching what the scheduled task and service from [Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4) would leave on portal01 at 13:12. Then it finds processes both ways:

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/mem
# Write procmodel.py: a model (not Windows' real structures) that finds process records by walking the linked list and by scanning for their tag
cat > procmodel.py <<'EOF'
#!/usr/bin/env python3
"""Teaching model for Lesson 17.5, NOT Windows' real structures. Builds a small block of
made-up "kernel memory" holding process records, each tagged b'Proc' and linked to the
next, then finds processes two ways: walking the linked list from its head (the idea
behind Volatility's windows.pslist) and scanning every byte for the tag (the idea behind
windows.psscan). Optional: --hide PID unlinks a running process from the list."""
import random, struct, sys
from datetime import datetime, timezone

REC = struct.Struct('<4sIIqqQ28s')         # tag, pid, ppid, created, exited, next, name
def ts(text):
    return int(datetime.strptime(text, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp())
PROCS = [  # pid, ppid, name, created, exited ('' = still running at capture)
    (4, 0, 'System', '2026-10-28 06:02:11', ''),
    (520, 404, 'wininit.exe', '2026-10-28 06:02:19', ''),
    (612, 520, 'services.exe', '2026-10-28 06:02:20', ''),
    (1040, 612, 'svchost.exe', '2026-10-28 06:02:24', ''),
    (3120, 1040, 'w3wp.exe', '2026-11-04 07:15:02', ''),
    (4412, 612, 'updater.exe', '2026-11-03 11:40:05', ''),
    (5208, 1040, 'powershell.exe', '2026-11-04 13:10:00', '2026-11-04 13:10:04'),
]
hide = int(sys.argv[sys.argv.index('--hide') + 1]) if '--hide' in sys.argv else None
rng = random.Random(5)
mem = bytearray(rng.getrandbits(8) for _ in range(65536))
slots = rng.sample(range(1, 65536 // 64), len(PROCS))       # scatter the records
offsets = [s * 64 for s in slots]
linked = [i for i, p in enumerate(PROCS) if not p[4] and p[0] != hide]  # exited or hidden: unlinked
for i, (pid, ppid, name, made, gone) in enumerate(PROCS):
    nxt = offsets[linked[linked.index(i) + 1]] if i in linked and i != linked[-1] else 0
    mem[offsets[i]:offsets[i] + 64] = REC.pack(b'Proc', pid, ppid, ts(made),
                                               ts(gone) if gone else 0, nxt, name.encode())
mem[0:8] = struct.pack('<Q', offsets[linked[0]])             # the list head

def show(off):
    tag, pid, ppid, made, gone, nxt, name = REC.unpack_from(mem, off)
    fmt = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime('%m-%d %H:%M:%S') if t else '-'
    return pid, '  %5d %5d  %-14s  %s  %-14s  at offset %d' % (pid, ppid, name.rstrip(b'\0').decode(),
                                                            fmt(made), fmt(gone), off), gone

print('Walk the list from the head:')
walked, off = set(), struct.unpack_from('<Q', mem, 0)[0]
while off:
    pid, line, gone = show(off)
    walked.add(pid)
    print(line)
    off = REC.unpack_from(mem, off)[5]
print('Scan every byte for the tag:')
scanned = {}
pos = mem.find(b'Proc')
while pos != -1:
    if pos % 8 == 0 and pos + 64 <= len(mem):
        name = REC.unpack_from(mem, pos)[6].rstrip(b'\0')
        if name and all(32 < c < 127 for c in name):         # sanity checks, like a real scanner
            pid, line, gone = show(pos)
            scanned[pid] = gone
            print(line)
    pos = mem.find(b'Proc', pos + 1)
print('Found by scanning but not by walking:')
for pid in sorted(set(scanned) - walked):
    print('  %d: %s' % (pid, 'exited; a finished process whose record has not been reused yet'
                        if scanned[pid] else 'NO exit time; running but unlinked: investigate'))
EOF
# Run the model: list walk, then scan
python3 procmodel.py
```

```text
Walk the list from the head:
      4     0  System          10-28 06:02:11  -               at offset 64704
    520   404  wininit.exe     10-28 06:02:19  -               at offset 51456
    612   520  services.exe    10-28 06:02:20  -               at offset 12992
   1040   612  svchost.exe     10-28 06:02:24  -               at offset 9792
   3120  1040  w3wp.exe        11-04 07:15:02  -               at offset 23040
   4412   612  updater.exe     11-03 11:40:05  -               at offset 64000
Scan every byte for the tag:
   1040   612  svchost.exe     10-28 06:02:24  -               at offset 9792
    612   520  services.exe    10-28 06:02:20  -               at offset 12992
   3120  1040  w3wp.exe        11-04 07:15:02  -               at offset 23040
   5208  1040  powershell.exe  11-04 13:10:00  11-04 13:10:04  at offset 38336
    520   404  wininit.exe     10-28 06:02:19  -               at offset 51456
   4412   612  updater.exe     11-03 11:40:05  -               at offset 64000
      4     0  System          10-28 06:02:11  -               at offset 64704
Found by scanning but not by walking:
  5208: exited; a finished process whose record has not been reused yet
```

The picture lines up the two searches: the walk follows each record's link from the list head, and the scan reads every tag in offset order.

![The teaching model's two ways to find processes: walking the linked list from its head reaches six records, System, wininit.exe, services.exe, svchost.exe, w3wp.exe and updater.exe, while scanning every byte for the Proc tag finds seven in offset order, including powershell.exe 5208, which exited at 13:10:04 and is no longer linked](assets/17-05-walk-scan.svg)

Walking the list finds six processes, the ones the system considered active, including `updater.exe` (the `PortalUpdater` service, started at 11:40:05 on November 3, two seconds after the service was installed). Scanning finds seven, in the order they sit in memory. The extra one is process 5208, `powershell.exe`, started at 13:10:00 by process 1040 and exited at 13:10:04. That's the `PortalSync` task's 13:10 run, two minutes before the capture: finished and unlinked, but its record not yet reused. The event log in [Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4) only went to 12:15, so memory adds a run the exported events didn't cover.

The model labels the difference correctly: an exited process found only by scanning is normal. What would deserve investigation is a process found only by scanning that has no exit time, because a running process missing from the list may have been unlinked deliberately. Try it Part 2 shows that pattern. On a real image, remember smear before you conclude anything from a single record.

How the model works: `struct` packs each record into 64 bytes in a fixed layout, described by the format `'<4sIIqqQ28s'`. `<` means little-endian, `4s` is the four-byte tag, each `I` is a 4-byte unsigned number (the PID, then the PPID), each `q` is an 8-byte number (the created and exited times, in seconds since January 1, 1970 UTC, with 0 meaning not exited), `Q` is the 8-byte offset of the next record (0 ends the list) and `28s` is the name. The first 8 bytes of the block hold the offset of the first record: the list head. The walk follows those offsets. The scan uses `find` to look for `Proc` at every position and keeps a match only if it starts on a multiple of 8 and holds a printable name. `--hide PID` builds the list without that process, so the record before it points past it, but its record stays in memory, tag and all.

Where it isn't Windows: a real process record (an `_EPROCESS` structure) is far larger than 64 bytes, and its layout changes between Windows builds, which is why symbol tables matter. The `Proc` tag sits in the pool header in front of the record, not inside it. The real list is circular and doubly linked: each record points to both the next and the previous record, and those pointers are virtual addresses that have to be translated to positions in the image, not file offsets. Real scanners such as `windows.psscan` also check far more than a name before accepting a match. The model teaches the idea, not the layout.

### Worked example: a real run on a Windows 11 lab VM

The models above are tidy. Real images aren't, so here is what Volatility 3 version 2.28.2 printed on November 14, 2026 for a memory image of a Windows 11 evaluation VM built for this course: a clean install, started and left at the lock screen for three minutes, with nothing malicious on it. You can't rerun these blocks without a Windows VM of your own, so they sit in plain boxes; every line in them is copied from that run, with rows and columns left out where marked.

The image was taken from outside the guest. VirtualBox's own command writes the VM's memory to a file from the host, so nothing has to be installed or run inside the machine being captured, and the hash was recorded before anything else touched the file:

**Windows PowerShell**
```
# Write the running VM's memory to a file
VBoxManage debugvm "Win11-Eval" dumpvmcore --filename win11-eval.elf
# Record the file's SHA-256
Get-FileHash win11-eval.elf -Algorithm SHA256
```

The VM has 4,096 MB of memory and the file is 4,438,808,864 bytes: VirtualBox writes an ELF core file, the format Linux uses for crash dumps, with the guest's memory inside it, and Volatility reads that format directly. `windows.info` confirms the tool can make sense of the image (11 of its 21 rows shown):

```text
Kernel Base          0xf80281a00000
Is64Bit              True
layer_name           0 WindowsIntel32e
memory_layer         1 Elf64Layer
base_layer           2 FileLayer
Major/Minor          15.26100
KeNumberProcessors   1
SystemTime           2026-11-14 18:13:45+00:00
NtSystemRoot         C:\Windows
NtMajorVersion       10
NtMinorVersion       0
```

`Elf64Layer` is Volatility reading the VirtualBox file, `26100` is the Windows build (Windows 11 version 24H2, which still calls itself version 10.0 internally), and `SystemTime` is the guest's clock at capture. It matches the second the host started the dump, 18:13:45 UTC. The first run took 85 seconds, most of it downloading and converting Microsoft's symbols for this exact kernel; later plugins took 46 to 103 seconds each.

`windows.pslist` listed 104 processes. Nine of them follow; five of its eleven columns and the fractions of a second are left out:

```text
  PID  PPID  ImageFileName   Threads  CreateTime (UTC)        ExitTime
    4     0  System              142  2026-11-14 19:10:55     N/A
  412     4  smss.exe              2  2026-11-14 19:10:55     N/A
  624   532  wininit.exe           2  2026-11-14 19:11:14     N/A
  720   624  services.exe          8  2026-11-14 19:11:14     N/A
 1748   720  VBoxService.ex       13  2026-11-14 19:11:17     N/A
 1828   720  svchost.exe           9  2026-11-14 19:11:18     N/A
 1908   720  svchost.exe           8  2026-11-14 18:11:19     N/A
 3068   720  MsMpEng.exe          29  2026-11-14 18:11:24     N/A
 2356  1768  SearchProtocol        8  2026-11-14 18:13:43     N/A
```

Three things here are worth a second look. Names are cut at 14 characters (`VBoxService.ex`, `SearchProtocol`), because the process record keeps only a short name; `windows.cmdline` gives the full path. `wininit.exe` names parent 532, and no process 532 is in this list or in the scan: its parent exited during startup, exactly the innocent missing parent that Try it Part 3 asks about. And the clock runs backwards: the first 33 processes are stamped 19:10:53 to 19:11:18, and everything after is stamped from 18:11:19 on. The guest started with its clock an hour fast and something corrected it between process 1828 and process 1908, which started a second apart on the clock but an hour apart on paper; the VM's time synchronization is the likely cause, but the image alone doesn't say what did it. Every creation time before the correction is an hour off. Sort this list by time without noticing and Windows appears to have started 57 minutes after the capture. A timestamp in memory is what the clock said at that moment, not what the time was.

Now the three results that don't match the tidy picture:

- **The scan was not a superset.** `windows.psscan` returned 103 processes, not 104 or more. It missed `System` (process 4) and found no exited processes at all, although several had exited during startup. Scanning finds only records that still exist and that pass its checks, so "not in psscan" proves as little as "not in pslist". Compare both, as the model taught, and expect neither to be complete.
- **An empty table was a tool failure, not an answer.** `windows.netscan` printed its header and no rows. Run again with `-vv` (very verbose), it logged candidate after candidate as `invalid due to invalid tcp state`: version 2.28.2 found the records but couldn't interpret them on this build. `windows.netstat`, which finds the same information by walking the network stack's own tables, listed 53 endpoints on the same image, 27 listening TCP ports and 26 UDP. If the lesson's examiner had run only `windows.netscan` and written "no network connections in memory", the report would have been wrong.
- **Every malfind hit was the antivirus.** `windows.malware.malfind` reported 13 regions, all private, all `PAGE_EXECUTE_READWRITE`, all in process 3068, `MsMpEng.exe`: Microsoft Defender's scanning engine, on a clean install with no malware on it. Some were even labeled `Function prologue`, meaning they start the way compiled functions start. That is what a candidate list looks like: 13 hits to explain, and here one explanation covers them all.

None of that means the tool is bad. It means a plugin's output is evidence about what the tool could read, on this build, with this version. Record the tool version and the Windows build in your notes (`windows.info` gives you the build), cross-check one plugin against another that works a different way, and treat an empty result as a question before you treat it as a finding.

### Check your understanding

1. The strings search found `203.0.113.77` in an HTTP header. Why can't you write "updater.exe sent data to 203.0.113.77" from that alone, and which Volatility plugins would you run to test it?
2. `windows.psscan` finds a process that `windows.pslist` doesn't. Give two innocent explanations and one that should worry you, and say what in the record helps you tell them apart.
3. Why would a Linux memory image from Northstar's files02 be harder to analyze with Volatility 3 than portal01's, and what should the team do about it before the next incident?

## Common mistakes

**Searching only ASCII.** Windows stores most text in UTF-16. Search both encodings, or you'll miss command lines, paths and registry data.

**Treating a strings hit as attribution.** Finding text in a memory image shows it was in memory somewhere. Which process held it, and when, needs structure-aware analysis.

**Trusting one process listing.** Walking the list shows what the system considered active; scanning finds exited and unlinked processes too. Compare both, and explain every difference.

**Reading malfind as a verdict.** Writable, executable memory is also what browsers and .NET programs create legitimately. Every hit is a lead to explain.

**Forgetting smear.** A memory image of a running machine isn't one instant. Odd single records may be capture artifacts; look for corroboration.

## Try it

Parts 1 to 4 take about 25 minutes. Part 5 needs your Windows lab VM and about an hour, most of it waiting for Volatility. Work in `~/m17lab/mem` as an ordinary user. Parts 1 to 4 need no sudo, no network and no Sleuth Kit, and run the same in WSL2 and the lab guest once `strings` is installed (see Before you start); Part 5 needs the network once, the first time Volatility downloads symbols for your Windows build. You need three files from the worked examples: `portal01-mem.bin`, `portal01-mem.sha256` and `procmodel.py`. If any is missing, rerun both worked examples' blocks from the top; the builder makes the same bytes every time, so the hash will match. No part changes the evidence: Part 4 writes two new files of its own, and rerunning it simply overwrites them.

**Part 1: What the minimum length costs you**

Purpose: see how `-n`, the minimum string length, trades noise for coverage. Without `-n`, strings uses 4 characters.

Do: check the image's hash first, then count the ASCII strings at two minimums (`wc -l` counts lines, and strings prints one string per line), and try a long minimum on the UTF-16 search.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/mem
# Confirm the sample is unchanged
sha256sum -c portal01-mem.sha256
# Print a heading
echo '== ASCII, -n 30'
# Count ASCII strings at least 30 characters long (-n 30)
strings -a -n 30 portal01-mem.bin | wc -l
# Print a heading
echo '== ASCII, -n 8'
# Count ASCII strings at least 8 characters long
strings -a -n 8 portal01-mem.bin | wc -l
# Print a heading
echo '== UTF-16LE, -n 30'
# Print UTF-16LE strings at least 30 characters long, with their offsets
strings -a -n 30 -t d -e l portal01-mem.bin
```

```text
portal01-mem.bin: OK
== ASCII, -n 30
0
== ASCII, -n 8
994
== UTF-16LE, -n 30
 660288 powershell.exe -NoProfile -WindowStyle Hidden -File C:\ProgramData\PortalSync\sync.ps1
1838984 C:\ProgramData\PortalSync\updater.exe
```

Expected: `portal01-mem.bin: OK`, then a count of 0 at `-n 30`, a much larger count at `-n 8`, and, at `-n 30`, the two long UTF-16 strings from the worked example at offsets 660288 and 1838984. How many strings does each ASCII search find, and what does a long minimum cost you? Remember the Host line is 18 characters.

If it differs: if `sha256sum -c` prints `FAILED` or can't open the file, it isn't the image the builder makes; rerun the builder block and check again. If the hash is `OK` but the count at `-n 8` differs, your `strings` may treat some bytes differently: this lesson was tested with GNU strings from binutils 2.42, and `strings --version` shows yours.

**Part 2: Hide a running process**

Purpose: see the pattern a hidden process leaves, and how it differs from a process that exited.

Do: run the model with `--hide 4412`, which unlinks `updater.exe` from the list but leaves its record in memory. `sed -n '/Found by scanning/,$p'` prints only the lines from the first one containing `Found by scanning` to the end: `-n` stops sed printing every line, `$` means the last line and `p` prints.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/mem
# Unlink PID 4412 from the list (--hide), then print from the "Found by scanning" line to the end (sed -n '/.../,$p')
python3 procmodel.py --hide 4412 | sed -n '/Found by scanning/,$p'
```

```text
Found by scanning but not by walking:
  4412: NO exit time; running but unlinked: investigate
  5208: exited; a finished process whose record has not been reused yet
```

Expected: the heading and two processes found by scanning but not by walking, 4412 and 5208. What does the model report for 4412, and how does it differ from 5208?

If it differs: if only 5208 appears, check that you typed `--hide 4412`; a PID that isn't in the model hides nothing. If the whole output appears, the `sed` part is missing or mistyped.

**Part 3: Hide a parent instead**

Purpose: see what unlinking does to the parent and child picture, and tell a suspicious missing parent from a normal one.

Do: hide `services.exe`, process 612, and read the whole output.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/mem
# Unlink PID 612 instead and run both searches
python3 procmodel.py --hide 612
```

```text
Walk the list from the head:
      4     0  System          10-28 06:02:11  -               at offset 64704
    520   404  wininit.exe     10-28 06:02:19  -               at offset 51456
   1040   612  svchost.exe     10-28 06:02:24  -               at offset 9792
   3120  1040  w3wp.exe        11-04 07:15:02  -               at offset 23040
   4412   612  updater.exe     11-03 11:40:05  -               at offset 64000
Scan every byte for the tag:
   1040   612  svchost.exe     10-28 06:02:24  -               at offset 9792
    612   520  services.exe    10-28 06:02:20  -               at offset 12992
   3120  1040  w3wp.exe        11-04 07:15:02  -               at offset 23040
   5208  1040  powershell.exe  11-04 13:10:00  11-04 13:10:04  at offset 38336
    520   404  wininit.exe     10-28 06:02:19  -               at offset 51456
   4412   612  updater.exe     11-03 11:40:05  -               at offset 64000
      4     0  System          10-28 06:02:11  -               at offset 64704
Found by scanning but not by walking:
  612: NO exit time; running but unlinked: investigate
  5208: exited; a finished process whose record has not been reused yet
```

Expected: the walk lists five processes, the scan lists the same seven records as the worked example, and two processes are found only by scanning. In the walk, which processes now name a parent the walk doesn't show? `wininit.exe`'s parent, 404, is missing from both lists. Is that suspicious too?

If it differs: the scan should show the same seven records at the same offsets as the worked example, because hiding changes only the links, not where records sit. If it doesn't, rerun the worked example's `procmodel.py` block to recreate the script.

**Part 4: Write the finding**

Purpose: turn a tool result into a finding a reviewer can check: what you observed, what you infer, how confident you are, and what you'd ask for next.

Do: save the Part 2 model run as the evidence your note cites, and record its hash. `>` overwrites, so rerunning is safe.

**Linux**

```bash
# Work in the lab folder
cd ~/m17lab/mem
# Save the Part 2 run as evidence (> overwrites, so rerunning is safe)
python3 procmodel.py --hide 4412 > model-hide4412.txt
# Hash it; tee shows the hash and saves it in model-hide4412.sha256
sha256sum model-hide4412.txt | tee model-hide4412.sha256
```

```text
eaa69cecd39608c0ac2dd49094cef3d5707a533d32bda66e25c6927bbc8353d4  model-hide4412.txt
```

Then, in your own notes, write an evidence note of four to six sentences about process 4412 as if this were a real image. Include one observation (which record, where, which fields), one inference with at least one other explanation, a confidence level with its reason, and the next evidence you'd request or the plugins you'd run to test it. Use UTC times, and name the file and hash you cite.

Expected: one hash line for `model-hide4412.txt`, the same on every run because the model's output is fixed, and a note that keeps what the record shows apart from what it might mean.

If it differs: if your note says "4412 was hidden by malware", you've written an inference as an observation. The record shows only that a process with no exit time is missing from the list; say what else could cause that, and what would settle it.

**Part 5: Five plugins on your own image**

Purpose: run Volatility yourself on a real Windows memory image and say, for each plugin, what it showed and what it couldn't. Everything above used a model or this lesson's printouts; this part is the real thing.

Do: you need the Windows 11 evaluation VM from earlier modules (the PC & lab setup page "Windows 11 lab VM" builds it; if yours has run out, see [When the 90 days are over](../../Reference_Library/Lab_Setup/70_windows11.md#when-the-90-days-are-over)), powered on and sitting at the lock screen, and the `~/vol3` environment from the start of this lesson. First take the image from outside the guest, on Windows, in PowerShell, exactly as the worked example did, then record its hash before anything else reads it (put your VM's name in place of `Win11-Eval`, and make the `mem` folder first with `mkdir $HOME\mem`):

**Windows PowerShell**
```
# Write the running VM's memory to a file
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" debugvm "Win11-Eval" dumpvmcore --filename "$HOME\mem\win11-eval.elf"
# Record the file's SHA-256
Get-FileHash "$HOME\mem\win11-eval.elf" -Algorithm SHA256
```

Then, in WSL2, run five plugins and keep each one's output in its own file. Put your image's path in `IMG`: a file in `C:\Users\<you>\mem` is `/mnt/c/Users/<you>/mem/win11-eval.elf` from Linux, so change `<you>` to your Windows user name. The output below is from the course's own image, the one the worked example used. The block takes several minutes; each line appears when a plugin finishes.

**Linux**

```bash
# Make a folder for your own image's results and move into it
mkdir -p ~/m17lab/own && cd ~/m17lab/own
# Put your memory image's path here (change <you> to your Windows user name)
IMG="/mnt/c/Users/<you>/mem/win11-eval.elf"
# For each of five Volatility plugins:
for p in windows.info windows.pslist windows.cmdline windows.netstat windows.malware.malfind; do
  # Run it on the image quietly (-q, -f = the image file), saving its output and errors in its own file
  ~/vol3/bin/vol -q -f "$IMG" $p > $p.txt 2>&1
  # Print the plugin, its exit status and how many lines it wrote
  echo "$p exit $? lines $(wc -l < $p.txt)"
done
```

```text
windows.info exit 0 lines 25
windows.pslist exit 0 lines 108
windows.cmdline exit 0 lines 108
windows.netstat exit 0 lines 57
windows.malware.malfind exit 0 lines 69
```

`-q` hides the progress line. Exit 0 and a line count only say a plugin finished, not that it understood the image. Now open each file (`less windows.info.txt`, `q` to quit) and write two lines per plugin: what it shows on your image, and one thing it doesn't show or got wrong. Use the worked example's three surprises as the standard: count the processes, look for a parent that isn't in the list, compare `windows.cmdline`'s full paths with `windows.pslist`'s cut names, count `windows.netstat`'s listening ports, and name the process behind every `windows.malware.malfind` hit.

Expected: five files and ten lines of notes, plus the image's SHA-256 at the top. On a clean VM, every malfind hit should have an innocent owner; if one doesn't, write it up as Part 4 taught, as an observation with other explanations, not a verdict.

If it differs: `VBoxManage` saying the VM isn't running means it must be started first; the dump is taken from a running guest. If a plugin's file holds a Python traceback or "Unsatisfied requirement", the image isn't readable to it: run `windows.info` alone with `-vv` and read the last lines. If `windows.netstat` prints only a header, try `windows.netscan` and compare, as the worked example did. The image holds everything that was in the VM's memory, so keep it on your own disk and never publish it; your notes are what go into your portfolio.

## Summary

- Memory forensics reconstructs a system's state at the moment of capture: processes, command lines, connections and code that never reached disk.
- Tools need a symbol table for the exact operating system build. Volatility 3 builds Windows ones from Microsoft's symbols; Linux and macOS ones must come from that exact kernel.
- A strings search is a fast way to find leads, in both ASCII and UTF-16, but it can't say which process held the text or when.
- `windows.pslist` walks the active-process list; `windows.psscan` and `windows.netscan` use pool scanning and also find exited and unlinked objects.
- A process found only by scanning is normal if it exited, and worth investigating if it didn't; malfind hits are candidates, not verdicts.
- Memory smear can make a live capture inconsistent without any attacker involved.
- On a real Windows 11 image, the scan missed a process the walk found, one plugin printed nothing where another listed 53 endpoints, and every malfind hit was the antivirus: record tool version and build, and cross-check.

### Key terms

- **Memory forensics:** The analysis of a captured copy of a computer's memory to reconstruct its state at that moment, such as processes, connections and code.
- **Symbol table:** A description of an operating system build's data structures and key addresses that lets an analysis tool interpret raw memory from that build.
- **Volatility 3:** A free, open-source memory forensics framework that uses symbol tables and plugins to analyze Windows, Linux and macOS memory images.
- **Pool scanning:** Finding kernel objects by searching raw memory for the tags Windows writes in front of kernel allocations, then checking each match is a valid record.
- **Memory smear:** Inconsistency in a memory image caused by memory changing while it was being copied from a running system.

## Check your answers

1. **A strings hit only shows that the text was somewhere in physical memory at capture.** It doesn't say which process held it, whether the request was sent, received or just built, or when. Run `windows.netscan` for connections to `203.0.113.77` and the process that owned them, `windows.pslist` or `windows.pstree` to identify that process (and `windows.psscan`, in case it's unlinked), and `windows.cmdline` for its command line. Compare the result with the `SYN_SENT` connection from process 4412 that `netstat` showed eight minutes later.
2. **Innocent: the process exited and its record hasn't been reused yet, or memory smear corrupted the list during capture.** Worrying: a running process was unlinked from the list to hide it. An exit time in the record points to a finished process; no exit time, plus corroboration such as its own threads, handles or network connections in other plugins' output, points to hiding.
3. **Volatility 3 needs a symbol table built from that exact Linux kernel's debugging information,** and standard kernels often ship without it. If the team can't find a matching debug kernel, analysis may not be possible. Before the next incident, keep the debugging information for the kernels Northstar's servers run, build their symbol tables with dwarf2json and store them, and repeat that after every kernel update.

**Try it answers.**

1. In the real run, `-n 30` found 0 strings and `-n 8` found 994, while the UTF-16 search at `-n 30` still found the PowerShell command line and the `updater.exe` path. **A long minimum cuts the noise random bytes produce, but it also drops short real strings: the 18-character Host line disappears.** Real memory images produce millions of strings, so analysts filter with grep for what they're looking for rather than raising the minimum blindly.
2. The real run reported `4412: NO exit time; running but unlinked: investigate`, beside `5208: exited; ...`. **4412 has no exit time, so it was still running but missing from the list, the pattern of a deliberately hidden process; 5208 exited normally.** On a real image you'd look for corroboration (its threads, handles, connections) before calling it hiding.
3. In the real run, the walk showed `svchost.exe` (1040) and `updater.exe` (4412) with parent 612, which no longer appears in the walk, and the scan reported `612: NO exit time; running but unlinked: investigate`. **`wininit.exe`'s missing parent isn't suspicious by itself:** on real Windows, wininit's parent is a temporary copy of the session manager that exits during startup, so many processes legitimately name a parent that no longer exists. What makes 612 worth investigating is that the scan shows it still running.
4. **A model answer:** "Observation: in `model-hide4412.txt` (SHA-256 in `model-hide4412.sha256`), scanning found a record tagged `Proc` at offset 64000 for PID 4412, `updater.exe`, parent 612, created 2026-11-03 11:40:05 UTC with no exit time, and walking the active-process list from its head didn't reach it. Inference: a running process removed from the list, the pattern of deliberate hiding; memory smear or a damaged record could leave the same gap. Confidence: low on this record alone, raised by the `PortalUpdater` service and the `netstat` connection from process 4412, which both say it was running. Next: run `windows.cmdline` and `windows.netscan` for 4412, look for its threads and handles, and request the service's executable from the disk image with its hash." **The record is the observation; "hidden" is an inference that needs corroboration.** In a real report you'd cite the memory image's hash, not a model run.
5. **On the course's image, all five finished with exit 0.** `windows.info`: build 26100, one processor, `SystemTime` 2026-11-14 18:13:45 UTC, the moment the dump started. `windows.pslist`: 104 processes; `wininit.exe` names a parent, 532, that isn't in the list. `windows.cmdline`: the same 104, with full paths where `pslist` cut names to 14 characters (`VBoxService.ex` is `C:\Windows\System32\VBoxService.exe`); three processes, `System`, `Registry` and `MemCompression`, have no command line (`-`). `windows.netstat`: 53 endpoints, 27 TCP and 26 UDP, where `windows.netscan` had printed none. `windows.malware.malfind`: 13 regions, every one in process 3068, `MsMpEng.exe`, Microsoft Defender's engine. Your counts will differ; the habits are the same: a parent missing from the list, cut names checked against full paths, an empty table treated as a question, and an owner found for every malfind hit.

## Sources and further reading

Sources and facts checked as of November 13, 2026.

- FireEye (now Google Cloud Mandiant), [Highly Evasive Attacker Leverages SolarWinds Supply Chain to Compromise Multiple Global Victims With SUNBURST Backdoor](https://cloud.google.com/blog/topics/threat-intelligence/evasive-attacker-leverages-solarwinds-supply-chain-compromises-with-sunburst-backdoor) (December 13, 2020): TEARDROP, a memory-only dropper. CISA, [MAR-10320115-1.v1 - TEARDROP (Analysis Report AR21-039B)](https://www.cisa.gov/news-events/analysis-reports/ar21-039b) (February 2021): TEARDROP persists as a Windows service, decrypts a code buffer embedded in the DLL and loads its payload into memory.
- Volatility Foundation, [Volatility 3 documentation: Windows tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html) and [Symbol tables](https://volatility3.readthedocs.io/en/latest/symbol-tables.html): command syntax, Windows symbols from Microsoft's symbol server, Linux and macOS tables from matching debug kernels.
- Ubuntu Packages, [python3.12-venv in noble](https://packages.ubuntu.com/noble/python3.12-venv): the package `python3 -m venv` needs on Ubuntu 24.04.
- PyPI, [volatility3](https://pypi.org/project/volatility3/) (version 2.28.2, September 17, 2026, still the latest on November 13, 2026): the `volatility3` package, the `vol` command, `vol -f <image> windows.info`. Python Enhancement Proposals, [PEP 668](https://peps.python.org/pep-0668/): why Ubuntu 24.04 refuses `pip install` outside a virtual environment. Volatility 3 source, [windows/malfind.py](https://raw.githubusercontent.com/volatilityfoundation/volatility3/develop/volatility3/framework/plugins/windows/malfind.py) (checked November 13, 2026): the old name is a deprecated alias of `windows.malware.malfind`, with a removal date of June 7, 2026 in its source; [the same file at v2.26.2](https://github.com/volatilityfoundation/volatility3/blob/v2.26.2/volatility3/framework/plugins/windows/malfind.py) is the first release with the alias.
- Oracle, [VBoxManage debugvm](https://docs.oracle.com/en/virtualization/virtualbox/6.0/user/vboxmanage-debugvm.html): `dumpvmcore` creates a system dump of a running VM in the standard ELF core format with custom sections (the 6.0 manual page; the command ran unchanged on VirtualBox 7.2.10 on November 14, 2026). The real run in the last worked example: Volatility 3 2.28.2 under Python 3.12.3 on Ubuntu 24.04 (WSL2), November 14, 2026, on a memory image of the course's own Windows 11 evaluation VM (build 26100).
- man7.org, [strings(1)](https://man7.org/linux/man-pages/man1/strings.1.html): `-a`, `-n` (default minimum length 4), `-t` and `-e l` (16-bit little-endian).
- Volatility 3 source code on GitHub: [pslist.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/pslist.py) (walks `ActiveProcessLinks` from `PsActiveProcessHead`), [psscan.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/psscan.py) and [netscan.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/netscan.py) (pool scanning), [poolscanner.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/poolscanner.py) (the process tag `Proc` on Windows 8 and later), [pstree.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/pstree.py) (builds its tree from pslist's walk), [malfind.py](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/plugins/windows/malware/malfind.py) ("process memory ranges that potentially contain injected code").

---

Previous: [Windows and application artifacts](17-04_windows-artifacts.md) (Lesson 17.4)

[Module 17 overview](00_Module_overview.md)

Next: [Network forensics](17-06_network-forensics.md) (Lesson 17.6)
